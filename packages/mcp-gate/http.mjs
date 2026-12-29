#!/usr/bin/env node
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_MAX_PAYLOAD_BYTES,
  parseJsonStrict,
} from '../core/index.mjs';
import {
  DEFAULT_SENSITIVE_HEADERS,
  loadGateRuntime,
  makeJsonRpcError,
  McpPolicyProxy,
  stripSensitiveTokens,
} from './proxy.mjs';

function readBody(req, maxBytes = DEFAULT_MAX_PAYLOAD_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        reject(new Error(`Payload size exceeds limit of ${maxBytes} bytes`));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function parseHeaderGrant(rawHeader) {
  if (!rawHeader || typeof rawHeader !== 'string') return null;
  const trimmed = rawHeader.trim();
  try {
    if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
      return JSON.parse(trimmed);
    }
    const decoded = Buffer.from(trimmed, 'base64').toString('utf8');
    return JSON.parse(decoded);
  } catch {
    return null;
  }
}

function sanitizeHeaders(incomingHeaders, extraStripHeaders = []) {
  const blocked = new Set(DEFAULT_SENSITIVE_HEADERS);
  for (const h of extraStripHeaders) {
    blocked.add(String(h).toLowerCase());
  }
  blocked.add('host');
  blocked.add('content-length');
  blocked.add('connection');

  const out = {};
  for (const [k, v] of Object.entries(incomingHeaders)) {
    if (!blocked.has(k.toLowerCase()) && v !== undefined) {
      out[k] = v;
    }
  }
  return out;
}

function buildTargetUrl(upstreamBase, reqUrl) {
  const base = new URL(upstreamBase);
  const incoming = new URL(reqUrl || '/', 'http://localhost');
  if (base.pathname === '/' || base.pathname === '') {
    base.pathname = incoming.pathname;
  } else if (incoming.pathname !== '/' && !incoming.pathname.startsWith(base.pathname)) {
    base.pathname = base.pathname.replace(/\/$/, '') + incoming.pathname;
  }
  if (incoming.search) {
    base.search = incoming.search;
  }
  return base;
}

function forwardHttpRequest(targetUrl, { method, headers, bodyBuffer }) {
  const transport = targetUrl.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const outHeaders = { ...headers };
    if (bodyBuffer !== undefined) {
      outHeaders['content-length'] = String(bodyBuffer.length);
    }

    const upstreamReq = transport.request(
      targetUrl,
      { method, headers: outHeaders },
      (upstreamRes) => {
        const chunks = [];
        upstreamRes.on('data', (c) => chunks.push(c));
        upstreamRes.on('end', () => {
          resolve({
            statusCode: upstreamRes.statusCode ?? 200,
            headers: upstreamRes.headers,
            bodyBuffer: Buffer.concat(chunks),
          });
        });
      }
    );

    upstreamReq.on('error', reject);
    if (bodyBuffer !== undefined && bodyBuffer.length > 0) {
      upstreamReq.write(bodyBuffer);
    }
    upstreamReq.end();
  });
}

function writeUpstreamResponse(res, upstreamRes, extraHeaders = {}) {
  const headers = { ...upstreamRes.headers, ...extraHeaders };
  delete headers['transfer-encoding'];
  headers['content-length'] = String(upstreamRes.bodyBuffer.length);
  res.writeHead(upstreamRes.statusCode, headers);
  res.end(upstreamRes.bodyBuffer);
}

/**
 * Create a Streamable HTTP reverse proxy server for a remote MCP server
 * using Node's built-in node:http / node:https modules.
 */
export function createHttpGateServer({
  proxy,
  upstreamUrl,
  stripHeaders = [],
}) {
  const server = http.createServer(async (req, res) => {
    try {
      const targetUrl = buildTargetUrl(upstreamUrl, req.url);
      const cleanHeaders = sanitizeHeaders(req.headers, stripHeaders);
      const fallbackGrantChain = parseHeaderGrant(req.headers['x-agent-grant']);

      if (req.method !== 'POST') {
        const body = req.method === 'GET' || req.method === 'HEAD' || req.method === 'DELETE'
          ? undefined
          : await readBody(req);
        const upstreamRes = await forwardHttpRequest(targetUrl, {
          method: req.method,
          headers: cleanHeaders,
          bodyBuffer: body,
        });
        writeUpstreamResponse(res, upstreamRes);
        return;
      }

      let rawBody;
      try {
        rawBody = await readBody(req);
      } catch (err) {
        const errPayload = Buffer.from(
          JSON.stringify(makeJsonRpcError(null, -32700, err.message)),
          'utf8'
        );
        res.writeHead(413, {
          'content-type': 'application/json',
          'content-length': String(errPayload.length),
        });
        res.end(errPayload);
        return;
      }

      let parsed;
      try {
        parsed = parseJsonStrict(rawBody.toString('utf8'));
      } catch (err) {
        const errPayload = Buffer.from(
          JSON.stringify(makeJsonRpcError(null, -32700, `Parse error: ${err.message}`)),
          'utf8'
        );
        res.writeHead(400, {
          'content-type': 'application/json',
          'content-length': String(errPayload.length),
        });
        res.end(errPayload);
        return;
      }

      // Single JSON-RPC message path (standard MCP Streamable HTTP POST)
      if (!Array.isArray(parsed)) {
        if (parsed?.method !== 'tools/call') {
          const sanitized = stripSensitiveTokens(parsed, proxy.stripMetaKeys);
          const upstreamRes = await forwardHttpRequest(targetUrl, {
            method: 'POST',
            headers: { ...cleanHeaders, 'content-type': 'application/json' },
            bodyBuffer: Buffer.from(JSON.stringify(sanitized), 'utf8'),
          });
          writeUpstreamResponse(res, upstreamRes);
          return;
        }

        let capturedUpstream = null;
        const outcome = await proxy.interceptMessage(
          parsed,
          async (sanitized) => {
            const upstreamRes = await forwardHttpRequest(targetUrl, {
              method: 'POST',
              headers: { ...cleanHeaders, 'content-type': 'application/json' },
              bodyBuffer: Buffer.from(JSON.stringify(sanitized), 'utf8'),
            });
            capturedUpstream = upstreamRes;
            const ct = String(upstreamRes.headers['content-type'] ?? '');
            if (ct.includes('application/json')) {
              try {
                return JSON.parse(upstreamRes.bodyBuffer.toString('utf8'));
              } catch {
                // fall through to raw wrapper
              }
            }
            return {
              statusCode: upstreamRes.statusCode,
              contentType: ct,
              body: upstreamRes.bodyBuffer.toString('utf8'),
            };
          },
          { fallbackGrantChain }
        );

        if (outcome.blocked) {
          const bodyBuf = outcome.response
            ? Buffer.from(JSON.stringify(outcome.response), 'utf8')
            : Buffer.alloc(0);
          res.writeHead(outcome.response ? 200 : 202, {
            'content-type': 'application/json',
            'content-length': String(bodyBuf.length),
            'x-agent-grant-decision': outcome.receipt.decision,
            'x-agent-grant-receipt-id': outcome.receipt.receipt_id,
          });
          res.end(bodyBuf);
          return;
        }

        writeUpstreamResponse(res, capturedUpstream, {
          'x-agent-grant-decision': outcome.receipt.decision,
          'x-agent-grant-receipt-id': outcome.receipt.receipt_id,
        });
        return;
      }

      // JSON-RPC batch array path
      const results = [];
      for (const item of parsed) {
        const outcome = await proxy.interceptMessage(
          item,
          async (sanitized) => {
            const upstreamRes = await forwardHttpRequest(targetUrl, {
              method: 'POST',
              headers: { ...cleanHeaders, 'content-type': 'application/json' },
              bodyBuffer: Buffer.from(JSON.stringify(sanitized), 'utf8'),
            });
            return JSON.parse(upstreamRes.bodyBuffer.toString('utf8'));
          },
          { fallbackGrantChain }
        );
        if (outcome.response !== null && outcome.response !== undefined) {
          results.push(outcome.response);
        }
      }

      const batchBuf = Buffer.from(JSON.stringify(results), 'utf8');
      res.writeHead(200, {
        'content-type': 'application/json',
        'content-length': String(batchBuf.length),
      });
      res.end(batchBuf);
    } catch (err) {
      const errPayload = Buffer.from(
        JSON.stringify(makeJsonRpcError(null, -32603, `MCP gate proxy error: ${err.message}`)),
        'utf8'
      );
      res.writeHead(502, {
        'content-type': 'application/json',
        'content-length': String(errPayload.length),
      });
      res.end(errPayload);
    }
  });

  return server;
}

function parseCliArgs(argv) {
  const getFlag = (name, fallback = undefined) => {
    const idx = argv.indexOf(`--${name}`);
    if (idx === -1 || idx + 1 >= argv.length) return fallback;
    return argv[idx + 1];
  };

  return {
    help: argv.includes('--help') || argv.includes('-h'),
    upstream: getFlag('upstream'),
    port: Number(getFlag('port', '3000')),
    host: getFlag('host', '127.0.0.1'),
    configPath: getFlag('config'),
    keysPath: getFlag('keys'),
    gateKeyPath: getFlag('gate-key'),
    ledgerPath: getFlag('ledger'),
    aud: getFlag('aud'),
  };
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help || !opts.upstream) {
    console.error(
      'Usage: node packages/mcp-gate/http.mjs --upstream <url> [--port 3000] [--host 127.0.0.1] --config <config.json> --keys <keys.json> [--gate-key <gate.json>] [--ledger <receipts.jsonl>] [--aud <uri>]'
    );
    process.exit(opts.help ? 0 : 1);
  }

  const runtime = loadGateRuntime(opts);
  const proxy = new McpPolicyProxy({
    config: runtime.config,
    policyGate: runtime.policyGate,
  });

  const server = createHttpGateServer({
    proxy,
    upstreamUrl: opts.upstream,
  });

  server.listen(opts.port, opts.host, () => {
    console.log(`mcp-gate HTTP proxy listening on http://${opts.host}:${opts.port} -> ${opts.upstream}`);
  });
}
