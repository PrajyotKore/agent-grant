#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_MAX_PAYLOAD_BYTES, mintGrant, parseJsonStrict } from '../core/index.mjs';
import { loadPersistentKeyRing } from './keys.mjs';
import { verifyJwt } from './oidc.mjs';
import { RevocationStore } from './revocations.mjs';

function readJsonBody(req, maxBytes = DEFAULT_MAX_PAYLOAD_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (c) => {
      total += c.length;
      if (total > maxBytes) {
        req.destroy();
        reject(new Error(`Payload size exceeds limit of ${maxBytes} bytes`));
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8').trim();
      if (!text) return resolve({});
      try {
        resolve(parseJsonStrict(text, { maxBytes }));
      } catch (err) {
        reject(new Error(`Invalid JSON request body: ${err.message}`));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = Buffer.from(JSON.stringify(payload, null, 2) + '\n', 'utf8');
  res.writeHead(statusCode, {
    'content-type': 'application/json',
    'content-length': String(body.length),
    ...extraHeaders,
  });
  res.end(body);
}

function extractBearerToken(req, body) {
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  if (typeof body?.token === 'string') {
    return body.token.trim();
  }
  return '';
}

function timingSafeMatch(a, b) {
  const bufA = Buffer.from(String(a ?? ''), 'utf8');
  const bufB = Buffer.from(String(b ?? ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function defaultMapSub(claims, prefix = 'user:') {
  if (typeof claims.sub === 'string' && claims.sub.includes(':')) {
    return claims.sub;
  }
  if (typeof claims.email === 'string' && claims.email) {
    return `${prefix}${claims.email}`;
  }
  return `${prefix}${claims.sub}`;
}

/**
 * Create a stateless HTTP grant broker & revocation server using node:http.
 */
export function createBrokerServer({
  keyRing,
  verifyOidcToken = null,
  oidcKeys = {},
  oidcIssuer = undefined,
  oidcAudience = undefined,
  revocationStore = new RevocationStore(),
  crlTtlSeconds = 30,
  defaultTtlSeconds = 600,
  minTtlSeconds = 60,
  maxTtlSeconds = 900,
  revokeAuthToken = null,
  mapSub = defaultMapSub,
  nowFn = () => Math.floor(Date.now() / 1000),
}) {
  if (!keyRing?.activeKey) {
    throw new Error('createBrokerServer requires a persistent keyRing');
  }

  return http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://localhost');
    const now = nowFn();

    try {
      if (req.method === 'GET' && url.pathname === '/.well-known/agent-grant-keys.json') {
        sendJson(res, 200, keyRing.getWellKnownPayload(), {
          'cache-control': 'public, max-age=300',
        });
        return;
      }

      if (req.method === 'GET' && url.pathname === '/revocations') {
        const crl = revocationStore.toSignedCrl(keyRing.activeKey, {
          ttlSeconds: crlTtlSeconds,
          now,
        });
        sendJson(res, 200, crl, {
          'cache-control': `public, max-age=${crlTtlSeconds}`,
        });
        return;
      }

      if (req.method === 'POST' && url.pathname === '/grants/mint') {
        let body;
        try {
          body = await readJsonBody(req);
        } catch (err) {
          sendJson(res, 400, { error: err.message });
          return;
        }

        const token = extractBearerToken(req, body);
        const oidcResult = verifyOidcToken
          ? await verifyOidcToken(token, { now, body, req })
          : verifyJwt(token, {
              keys: oidcKeys,
              issuer: oidcIssuer,
              audience: oidcAudience,
              now,
            });

        if (!oidcResult?.valid) {
          sendJson(res, 401, { error: oidcResult?.error || 'Unauthorized OIDC token' });
          return;
        }

        const { aud, actor, allow, deny = [], constraints = {} } = body;
        const requireApproval = body.require_approval ?? body.requireApproval ?? [];
        if (!aud || !actor?.id || !actor?.role || !Array.isArray(allow) || allow.length === 0) {
          sendJson(res, 400, {
            error: 'Request must include aud, actor{id, role}, and non-empty allow[]',
          });
          return;
        }

        const requestedTtl = body.ttlSeconds ?? body.ttl_seconds ?? defaultTtlSeconds;
        const ttlSeconds = Math.max(minTtlSeconds, Math.min(maxTtlSeconds, Number(requestedTtl)));
        if (!Number.isFinite(ttlSeconds)) {
          sendJson(res, 400, { error: 'Invalid ttlSeconds' });
          return;
        }

        const sub = mapSub(oidcResult.claims);
        const grant = mintGrant({
          sub,
          actor,
          aud,
          allow,
          deny,
          requireApproval,
          constraints,
          ttlSeconds,
          now,
          issuerKeyPair: keyRing.activeKey,
        });
        revocationStore.trackGrant(grant);

        sendJson(
          res,
          201,
          { grant, chain: [grant] },
          { 'cache-control': 'no-store' }
        );
        return;
      }

      if (req.method === 'POST' && url.pathname === '/grants/revoke') {
        if (revokeAuthToken) {
          const presented = extractBearerToken(req, null);
          if (!timingSafeMatch(presented, revokeAuthToken)) {
            sendJson(res, 401, { error: 'Unauthorized revocation request' });
            return;
          }
        }

        let body;
        try {
          body = await readJsonBody(req);
        } catch (err) {
          sendJson(res, 400, { error: err.message });
          return;
        }

        const grantId = body.grant_id;
        if (!grantId || typeof grantId !== 'string') {
          sendJson(res, 400, { error: 'Request must include grant_id' });
          return;
        }

        const cascade = body.cascade !== false;
        const revokedIds = revocationStore.revoke(grantId, {
          reason: body.reason || 'revoked',
          cascade,
          now,
        });

        sendJson(res, 200, {
          revoked: true,
          grant_id: grantId,
          cascade,
          revoked_ids: revokedIds,
          total_revoked: revocationStore.getRevokedIds().size,
        });
        return;
      }

      sendJson(res, 404, { error: `Not found: ${req.method} ${url.pathname}` });
    } catch (err) {
      sendJson(res, 500, { error: `Broker internal error: ${err.message}` });
    }
  });
}

function parseCliArgs(argv) {
  const getFlag = (name, fallback = undefined) => {
    const idx = argv.indexOf(`--${name}`);
    if (idx === -1 || idx + 1 >= argv.length) return fallback;
    return argv[idx + 1];
  };

  return {
    help: argv.includes('--help') || argv.includes('-h'),
    port: Number(getFlag('port', process.env.PORT || '4100')),
    host: getFlag('host', '127.0.0.1'),
    keyPath: getFlag('key'),
    oidcKeysPath: getFlag('oidc-keys'),
    revocationsPath: getFlag('revocations', process.env.AGENT_GRANT_REVOCATIONS_FILE),
    crlTtlSeconds: Number(getFlag('crl-ttl', '30')),
    issuer: getFlag('issuer', process.env.AGENT_GRANT_OIDC_ISSUER),
    audience: getFlag('audience', process.env.AGENT_GRANT_OIDC_AUDIENCE),
  };
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help) {
    console.error(
      'Usage: node packages/broker/server.mjs [--key <broker-keys.json>] [--oidc-keys <oidc-keys.json>] [--revocations <revocations.json>] [--port 4100] [--host 127.0.0.1] [--crl-ttl 30]'
    );
    process.exit(0);
  }

  const keyRing = loadPersistentKeyRing({ keyPath: opts.keyPath });
  const oidcKeys = opts.oidcKeysPath
    ? JSON.parse(fs.readFileSync(opts.oidcKeysPath, 'utf8'))
    : process.env.AGENT_GRANT_OIDC_KEYS_JSON
      ? JSON.parse(process.env.AGENT_GRANT_OIDC_KEYS_JSON)
      : {};
  const revocationStore = new RevocationStore({ filePath: opts.revocationsPath || null });

  const server = createBrokerServer({
    keyRing,
    oidcKeys,
    oidcIssuer: opts.issuer,
    oidcAudience: opts.audience,
    revocationStore,
    crlTtlSeconds: opts.crlTtlSeconds,
  });

  server.listen(opts.port, opts.host, () => {
    console.log(
      `agent-grant broker listening on http://${opts.host}:${opts.port} (active kid=${keyRing.activeKid})`
    );
  });
}
