import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import readline from 'node:readline';
import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import {
  generateKeyPair,
  mintGrant,
  attenuateGrant,
  PolicyGate,
  ReceiptLedger,
  verifyLedgerChain,
} from '../../core/index.mjs';
import {
  mapToolCall,
  McpPolicyProxy,
  createStdioGate,
  createHttpGateServer,
} from '../index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootConfig = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../../../agent-grant.config.json'), 'utf8')
);

function buildTestChain() {
  const brokerKey = generateKeyPair('broker_acme');
  const orchKey = generateKeyPair('agent_orchestrator');
  const gateKey = generateKeyPair('mcp_gate_finance');

  const trustedKeys = {
    [brokerKey.kid]: brokerKey.publicKey,
    [orchKey.kid]: orchKey.publicKey,
  };

  const root = mintGrant({
    sub: 'user:alice@acme.io',
    actor: { id: 'agent:orchestrator', role: 'planner' },
    aud: 'mcp://finance-db',
    allow: ['db.query:*'],
    deny: ['db.query:drop', 'db.export:*'],
    constraints: { max_rows: 500, allowed_tables: ['invoices_2026', 'vendors'] },
    ttlSeconds: 600,
    issuerKeyPair: brokerKey,
  });

  const worker = attenuateGrant({
    parentGrant: root,
    delegateActor: { id: 'agent:sql-worker', role: 'reader' },
    allow: ['db.query:select'],
    constraints: { max_rows: 50, allowed_tables: ['invoices_2026'] },
    issuerKeyPair: orchKey,
  });

  return { gateKey, trustedKeys, chain: [root, worker] };
}

test('mapToolCall maps SQL queries, constraints, multi-statements, and explicit tools', () => {
  const select = mapToolCall(rootConfig, 'query_sql', {
    sql: 'SELECT * FROM invoices_2026 LIMIT 10',
  });
  assert.deepEqual(select, {
    action: 'db.query:select',
    params: { table: 'invoices_2026', limit: 10 },
  });

  const drop = mapToolCall(rootConfig, 'query_sql', {
    sql: '/* test */ DROP TABLE invoices_2026;',
  });
  assert.deepEqual(drop, {
    action: 'db.query:drop',
    params: { table: 'invoices_2026' },
  });

  const multi = mapToolCall(rootConfig, 'query_sql', {
    sql: 'SELECT * FROM invoices_2026; DROP TABLE invoices_2026;',
  });
  assert.equal(multi.action, 'db.query:multi');

  const exp = mapToolCall(rootConfig, 'export_csv', { table: 'vendors', limit: 5 });
  assert.deepEqual(exp, {
    action: 'db.export:csv',
    params: { table: 'vendors', limit: 5 },
  });

  const unknown = mapToolCall(rootConfig, 'custom_ping', {});
  assert.equal(unknown.action, 'mcp.tool:custom_ping');
});

test('stdio MCP gate allows authorized read, strips sensitive tokens, blocks unauthorized write, and signs receipts', async () => {
  const { gateKey, trustedKeys, chain } = buildTestChain();
  const ledger = new ReceiptLedger({ gateKeyPair: gateKey });
  const policyGate = new PolicyGate({
    aud: 'mcp://finance-db',
    trustedKeys,
    ledger,
  });
  const proxy = new McpPolicyProxy({ config: rootConfig, policyGate });

  const clientIn = new PassThrough();
  const clientOut = new PassThrough();
  const mockServerPath = path.join(__dirname, 'mock-stdio-server.mjs');

  const { closed } = createStdioGate({
    proxy,
    command: process.execPath,
    args: [mockServerPath],
    input: clientIn,
    output: clientOut,
  });

  const responses = [];
  const outRl = readline.createInterface({ input: clientOut, crlfDelay: Infinity });
  const waitForCount = (count) =>
    new Promise((resolve) => {
      if (responses.length >= count) return resolve();
      const onLine = (line) => {
        if (!line.trim()) return;
        responses.push(JSON.parse(line));
        if (responses.length >= count) {
          outRl.off('line', onLine);
          resolve();
        }
      };
      outRl.on('line', onLine);
    });

  // 1. tools/list pass-through
  const p1 = waitForCount(1);
  clientIn.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }) + '\n');
  await p1;
  assert.equal(responses[0].result.tools.length, 2);

  // 2. Authorized SELECT (with sensitive _meta fields that must be stripped)
  const p2 = waitForCount(2);
  clientIn.write(
    JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'query_sql',
        arguments: { sql: 'SELECT * FROM invoices_2026 LIMIT 10' },
        _meta: {
          agent_grant: chain,
          token: 'super-secret-token',
          progressToken: 'prog-1',
        },
      },
    }) + '\n'
  );
  await p2;
  assert.equal(responses[1].id, 2);
  assert.equal(responses[1].error, undefined);
  assert.equal(responses[1].result.receivedParams._meta.agent_grant, undefined);
  assert.equal(responses[1].result.receivedParams._meta.token, undefined);
  assert.equal(responses[1].result.receivedParams._meta.progressToken, 'prog-1');

  // 3. Unauthorized DROP (blocked before upstream)
  const p3 = waitForCount(3);
  clientIn.write(
    JSON.stringify({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'query_sql',
        arguments: { sql: 'DROP TABLE invoices_2026' },
        _meta: { agent_grant: chain },
      },
    }) + '\n'
  );
  await p3;
  assert.equal(responses[2].id, 3);
  assert.equal(responses[2].error.code, -32003);
  assert.equal(responses[2].error.data.decision, 'DENY');
  assert.match(responses[2].error.message, /explicit deny rule/i);

  // 4. Missing grant
  const p4 = waitForCount(4);
  clientIn.write(
    JSON.stringify({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'query_sql',
        arguments: { sql: 'SELECT * FROM invoices_2026 LIMIT 5' },
      },
    }) + '\n'
  );
  await p4;
  assert.equal(responses[3].error.code, -32003);
  assert.equal(responses[3].error.data.decision, 'DENY');

  clientIn.end();
  outRl.close();
  await closed;

  const receipts = ledger.readAll();
  assert.equal(receipts.length, 3);
  assert.equal(receipts[0].decision, 'ALLOW');
  assert.equal(receipts[1].decision, 'DENY');
  assert.equal(receipts[2].decision, 'DENY');
  assert.equal(
    verifyLedgerChain(receipts, { [gateKey.kid]: gateKey.publicKey }).valid,
    true
  );
});

test('HTTP MCP gate proxies authorized calls, strips sensitive tokens/headers, and logs DENY receipts', async () => {
  const { gateKey, trustedKeys, chain } = buildTestChain();
  const ledger = new ReceiptLedger({ gateKeyPair: gateKey });
  const policyGate = new PolicyGate({
    aud: 'mcp://finance-db',
    trustedKeys,
    ledger,
  });
  const proxy = new McpPolicyProxy({ config: rootConfig, policyGate });

  const upstreamRequests = [];
  const upstreamServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : null;
      upstreamRequests.push({ method: req.method, url: req.url, headers: req.headers, body });
      const payload = JSON.stringify({
        jsonrpc: '2.0',
        id: body?.id ?? null,
        result: { rows: [{ invoice_id: 'INV-101' }] },
      });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(payload);
    });
  });

  await new Promise((resolve) => upstreamServer.listen(0, '127.0.0.1', resolve));
  const upstreamPort = upstreamServer.address().port;

  const gateServer = createHttpGateServer({
    proxy,
    upstreamUrl: `http://127.0.0.1:${upstreamPort}/mcp`,
  });
  await new Promise((resolve) => gateServer.listen(0, '127.0.0.1', resolve));
  const gatePort = gateServer.address().port;
  const gateUrl = `http://127.0.0.1:${gatePort}/mcp`;

  try {
    // 1. Authorized SELECT
    const allowRes = await fetch(gateUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer client-secret',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: {
          name: 'query_sql',
          arguments: { sql: 'SELECT * FROM invoices_2026 LIMIT 10' },
          _meta: { agent_grant: chain, api_key: 'secret-api-key' },
        },
      }),
    });
    assert.equal(allowRes.status, 200);
    assert.equal(allowRes.headers.get('x-agent-grant-decision'), 'ALLOW');
    const allowJson = await allowRes.json();
    assert.deepEqual(allowJson.result.rows, [{ invoice_id: 'INV-101' }]);

    // Upstream must NOT receive _meta.agent_grant, _meta.api_key, or authorization header
    assert.equal(upstreamRequests.length, 1);
    assert.equal(upstreamRequests[0].headers.authorization, undefined);
    assert.equal(upstreamRequests[0].body.params._meta, undefined);

    // 2. Unauthorized write (out-of-scope table)
    const denyRes = await fetch(gateUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: {
          name: 'query_sql',
          arguments: { sql: 'DELETE FROM vendors WHERE id = 1' },
          _meta: { agent_grant: chain },
        },
      }),
    });
    assert.equal(denyRes.status, 200);
    assert.equal(denyRes.headers.get('x-agent-grant-decision'), 'DENY');
    const denyJson = await denyRes.json();
    assert.equal(denyJson.error.code, -32003);
    assert.equal(denyJson.error.data.decision, 'DENY');
    assert.ok(denyJson.error.data.receipt_id.startsWith('rc_'));

    // Upstream was NOT called for the denied request
    assert.equal(upstreamRequests.length, 1);

    const receipts = ledger.readAll();
    assert.equal(receipts.length, 2);
    assert.equal(receipts[0].decision, 'ALLOW');
    assert.equal(receipts[1].decision, 'DENY');
    assert.equal(
      verifyLedgerChain(receipts, { [gateKey.kid]: gateKey.publicKey }).valid,
      true
    );
  } finally {
    gateServer.closeAllConnections?.();
    gateServer.close();
    upstreamServer.closeAllConnections?.();
    upstreamServer.close();
  }
});
