import http from 'node:http';
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateKeyPair,
  mintGrant,
  attenuateGrant,
  verifyGrantChain,
  ReceiptLedger,
  verifyLedgerChain,
  PolicyGate,
  parseJsonStrict,
  redactSecrets,
  sha256Hex,
  signObject,
  verifyWebhookHmac,
  mintApprovalToken,
  createWebhookApprovalHandler,
} from '../index.mjs';
import { createHttpGateServer, McpPolicyProxy } from '../../mcp-gate/index.mjs';

test('require_approval is monotonically inherited and pauses execution until signed webhook approval', async () => {
  const brokerKey = generateKeyPair('broker_1');
  const orchKey = generateKeyPair('agent_orch');
  const gateKey = generateKeyPair('gate_1');
  const approverKey = generateKeyPair('approver_secops');

  const trustedKeys = {
    [brokerKey.kid]: brokerKey.publicKey,
    [orchKey.kid]: orchKey.publicKey,
  };
  const trustedApproverKeys = {
    [approverKey.kid]: approverKey.publicKey,
  };

  const root = mintGrant({
    sub: 'user:alice@acme.io',
    actor: { id: 'agent:orchestrator', role: 'planner' },
    aud: 'mcp://finance-db',
    allow: ['db.query:*'],
    requireApproval: ['db.query:delete'],
    issuerKeyPair: brokerKey,
  });

  // Child automatically inherits require_approval and cannot drop it even if omitted
  const inheritedOnly = attenuateGrant({
    parentGrant: root,
    delegateActor: { id: 'agent:worker-inherited', role: 'writer' },
    allow: ['db.query:delete'],
    issuerKeyPair: orchKey,
  });
  assert.deepEqual(inheritedOnly.require_approval, ['db.query:delete']);

  // Forged child dropping require_approval must be rejected by verifyGrantChain
  const forgedDrop = {
    version: '0.1',
    grant_id: 'gr_drop_approval',
    parent_grant_id: root.grant_id,
    parent_sig_sha256: sha256Hex(root.sig),
    sub: root.sub,
    act: [...root.act, { id: 'agent:worker', role: 'writer' }],
    aud: root.aud,
    allow: ['db.query:delete'],
    deny: [...root.deny],
    constraints: {},
    iat: root.iat,
    exp: root.exp,
    issuer: orchKey.kid,
  };
  forgedDrop.sig = signObject(forgedDrop, orchKey.privateKey, 'sig');
  const dropVerify = verifyGrantChain({
    chain: [root, forgedDrop],
    trustedKeys,
    expectedAud: 'mcp://finance-db',
  });
  assert.equal(dropVerify.valid, false);
  assert.match(dropVerify.error, /Approval rule dropped/);

  // Valid child keeps inherited require_approval
  const worker = attenuateGrant({
    parentGrant: root,
    delegateActor: { id: 'agent:worker', role: 'writer' },
    allow: ['db.query:select', 'db.query:delete'],
    issuerKeyPair: orchKey,
  });
  assert.deepEqual(worker.require_approval, ['db.query:delete']);

  // Mock Slack/webhook receiver that verifies HMAC signature and posts back signed approval asynchronously
  const webhookSecret = 'whsec_test_secret_123';
  const receivedWebhooks = [];
  const webhookServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const sigOk = verifyWebhookHmac(raw, req.headers['x-agent-grant-signature'], webhookSecret);
      assert.equal(sigOk, true);
      const event = JSON.parse(raw);
      receivedWebhooks.push(event);
      res.writeHead(202, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ queued: true }));

      // Simulate human clicking "Approve" 30ms later
      setTimeout(async () => {
        const token = mintApprovalToken({
          requestId: event.request_id,
          grantId: event.grant_id,
          action: event.action,
          requestSha256: event.request_sha256,
          approverId: 'secops:bob@acme.io',
          approved: true,
          approverKeyPair: approverKey,
        });
        await fetch(event.callback_url, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ token }),
        });
      }, 30);
    });
  });

  await new Promise((resolve) => webhookServer.listen(0, '127.0.0.1', resolve));
  const whPort = webhookServer.address().port;

  try {
    const ledger = new ReceiptLedger({ gateKeyPair: gateKey });
    const approvalHandler = createWebhookApprovalHandler({
      webhookUrl: `http://127.0.0.1:${whPort}/webhook`,
      webhookSecret,
      gateKeyPair: gateKey,
      timeoutMs: 2000,
    });

    const gate = new PolicyGate({
      aud: 'mcp://finance-db',
      trustedKeys,
      ledger,
      trustedApproverKeys,
      approvalHandler,
    });

    let executed = false;
    const res = await gate.execute({
      grantChain: [root, worker],
      action: 'db.query:delete',
      params: { table: 'invoices_2026', id: 42 },
      handler: async () => {
        executed = true;
        return { deleted: 1 };
      },
    });

    assert.equal(executed, true);
    assert.equal(res.allowed, true);
    assert.equal(res.approver_id, 'secops:bob@acme.io');
    assert.equal(res.receipt.approver_id, 'secops:bob@acme.io');
    assert.equal(receivedWebhooks.length, 1);

    // Mismatched / replayed approval token for different params must be denied
    const wrongParamsToken = mintApprovalToken({
      grantId: worker.grant_id,
      action: 'db.query:delete',
      requestSha256: sha256Hex({ action: 'db.query:delete', params: { table: 'invoices_2026', id: 1 } }),
      approverId: 'secops:bob@acme.io',
      approverKeyPair: approverKey,
    });
    const replayDeny = await gate.execute({
      grantChain: [root, worker],
      action: 'db.query:delete',
      params: { table: 'invoices_2026', id: 999 },
      approvalToken: wrongParamsToken,
      handler: async () => ({ deleted: 1 }),
    });
    assert.equal(replayDeny.allowed, false);
    assert.match(replayDeny.reason, /request_sha256 mismatch/);

    const receipts = ledger.readAll();
    assert.equal(receipts.length, 2);
    assert.equal(
      verifyLedgerChain(receipts, { [gateKey.kid]: gateKey.publicKey }).valid,
      true
    );
  } finally {
    webhookServer.closeAllConnections?.();
    webhookServer.close();
  }
});

test('hardening rejects duplicate JSON keys, oversized payloads, future iat, and redacts raw secrets', async () => {
  // Duplicate keys (including unicode-escaped key name)
  assert.throws(
    () => parseJsonStrict('{"action":"select","action":"drop"}'),
    /Duplicate JSON key/
  );
  assert.throws(
    () => parseJsonStrict('{"a":1,"\\u0061":2}'),
    /Duplicate JSON key/
  );

  // Oversized payload
  assert.throws(
    () => parseJsonStrict('{"a":"' + 'x'.repeat(200) + '"}', { maxBytes: 100 }),
    /exceeds limit/
  );

  // Excessive depth
  assert.throws(
    () => parseJsonStrict('[[[[[1]]]]]', { maxDepth: 3 }),
    /nesting depth exceeds limit/
  );

  // Clock skew tolerance on iat
  const brokerKey = generateKeyPair('broker_1');
  const now = 1767000000;
  const nearFutureGrant = mintGrant({
    sub: 'user:alice@acme.io',
    actor: { id: 'agent:orch', role: 'planner' },
    aud: 'mcp://finance-db',
    allow: ['db.query:select'],
    now: now + 15,
    ttlSeconds: 300,
    issuerKeyPair: brokerKey,
  });
  assert.equal(
    verifyGrantChain({
      chain: [nearFutureGrant],
      trustedKeys: { [brokerKey.kid]: brokerKey.publicKey },
      expectedAud: 'mcp://finance-db',
      now,
      maxClockSkewSeconds: 30,
    }).valid,
    true
  );

  const farFutureGrant = mintGrant({
    sub: 'user:alice@acme.io',
    actor: { id: 'agent:orch', role: 'planner' },
    aud: 'mcp://finance-db',
    allow: ['db.query:select'],
    now: now + 90,
    ttlSeconds: 300,
    issuerKeyPair: brokerKey,
  });
  const farRes = verifyGrantChain({
    chain: [farFutureGrant],
    trustedKeys: { [brokerKey.kid]: brokerKey.publicKey },
    expectedAud: 'mcp://finance-db',
    now,
    maxClockSkewSeconds: 30,
  });
  assert.equal(farRes.valid, false);
  assert.match(farRes.error, /iat is in the future/);

  // Secret redaction preserves deterministic request_sha256 without storing raw secret
  const rawReq = {
    action: 'db.query:select',
    params: { table: 'invoices_2026', api_key: 'sk-live-secret-999', auth: 'Bearer tok-xyz' },
  };
  const redactedA = redactSecrets(rawReq);
  const redactedB = redactSecrets(rawReq);
  assert.equal(JSON.stringify(redactedA).includes('sk-live-secret-999'), false);
  assert.equal(JSON.stringify(redactedA).includes('tok-xyz'), false);
  assert.equal(sha256Hex(redactedA), sha256Hex(redactedB));

  // HTTP MCP gate rejects duplicate-key JSON payloads
  const gateKey = generateKeyPair('gate_1');
  const ledger = new ReceiptLedger({ gateKeyPair: gateKey });
  const gate = new PolicyGate({
    aud: 'mcp://finance-db',
    trustedKeys: { [brokerKey.kid]: brokerKey.publicKey },
    ledger,
  });
  const httpGate = createHttpGateServer({
    proxy: new McpPolicyProxy({ policyGate: gate }),
    upstreamUrl: 'http://127.0.0.1:1/unused',
  });
  await new Promise((resolve) => httpGate.listen(0, '127.0.0.1', resolve));
  try {
    const port = httpGate.address().port;
    const dupRes = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list"}',
    });
    assert.equal(dupRes.status, 400);
    const dupJson = await dupRes.json();
    assert.equal(dupJson.error.code, -32700);
    assert.match(dupJson.error.message, /Duplicate JSON key/);
  } finally {
    httpGate.closeAllConnections?.();
    httpGate.close();
  }
});

test('fuzz test: 200 random mutations on signed grants and receipts never verify', () => {
  const brokerKey = generateKeyPair('broker_fuzz');
  const orchKey = generateKeyPair('orch_fuzz');
  const gateKey = generateKeyPair('gate_fuzz');
  const trustedKeys = {
    [brokerKey.kid]: brokerKey.publicKey,
    [orchKey.kid]: orchKey.publicKey,
  };
  const trustedGateKeys = { [gateKey.kid]: gateKey.publicKey };

  const now = 1767000000;
  const root = mintGrant({
    sub: 'user:alice@acme.io',
    actor: { id: 'agent:orch', role: 'planner' },
    aud: 'mcp://finance-db',
    allow: ['db.query:*'],
    deny: ['db.query:drop'],
    constraints: { max_rows: 500, allowed_tables: ['invoices_2026'] },
    now,
    ttlSeconds: 600,
    issuerKeyPair: brokerKey,
  });
  const child = attenuateGrant({
    parentGrant: root,
    delegateActor: { id: 'agent:worker', role: 'reader' },
    allow: ['db.query:select'],
    constraints: { max_rows: 50, allowed_tables: ['invoices_2026'] },
    now: now + 5,
    issuerKeyPair: orchKey,
  });

  const ledger = new ReceiptLedger({ gateKeyPair: gateKey });
  ledger.append({
    grantId: child.grant_id,
    sub: child.sub,
    actorChain: [child.sub, 'agent:orch', 'agent:worker'],
    action: 'db.query:select',
    requestPayload: { table: 'invoices_2026', limit: 10 },
    responsePayload: { rows: [] },
    decision: 'ALLOW',
    reason: 'ok',
  });
  const baseReceipts = ledger.readAll();

  // Deterministic PRNG (xorshift32) for reproducible fuzzing
  let seed = 0x1337cafe;
  const nextInt = (max) => {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    return (seed >>> 0) % max;
  };

  for (let i = 0; i < 200; i++) {
    const mutatedChain = structuredClone([root, child]);
    const targetGrant = mutatedChain[i % 2];
    const kind = i % 5;

    if (kind === 0) {
      targetGrant.allow = ['*'];
    } else if (kind === 1) {
      targetGrant.sub = `user:mallory_${nextInt(10000)}@evil.io`;
    } else if (kind === 2) {
      targetGrant.exp += 1 + nextInt(1000);
    } else if (kind === 3) {
      // Flip one character in signature base64
      const sigPrefix = 'ed25519:';
      const body = targetGrant.sig.slice(sigPrefix.length);
      const pos = nextInt(body.length - 2);
      const altChar = body[pos] === 'A' ? 'B' : 'A';
      targetGrant.sig = sigPrefix + body.slice(0, pos) + altChar + body.slice(pos + 1);
    } else {
      targetGrant.constraints.max_rows = 501 + nextInt(1000);
    }

    const grantCheck = verifyGrantChain({
      chain: mutatedChain,
      trustedKeys,
      expectedAud: 'mcp://finance-db',
      now: now + 10,
    });
    assert.equal(grantCheck.valid, false, `Mutated grant unexpectedly verified on iter ${i}`);

    const mutatedReceipts = structuredClone(baseReceipts);
    const rc = mutatedReceipts[0];
    if (i % 3 === 0) {
      rc.decision = 'DENY';
    } else if (i % 3 === 1) {
      rc.request_sha256 = 'sha256:' + nextInt(999999).toString(16).padStart(64, '0');
    } else {
      const prefix = 'ed25519:';
      const b64 = rc.gate_sig.slice(prefix.length);
      const pos = nextInt(b64.length - 2);
      const alt = b64[pos] === 'C' ? 'D' : 'C';
      rc.gate_sig = prefix + b64.slice(0, pos) + alt + b64.slice(pos + 1);
    }

    const ledgerCheck = verifyLedgerChain(mutatedReceipts, trustedGateKeys);
    assert.equal(ledgerCheck.valid, false, `Mutated receipt unexpectedly verified on iter ${i}`);
  }
});
