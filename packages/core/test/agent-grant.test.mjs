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
} from '../index.mjs';

test('valid two-hop grant mint, attenuation, and verification', () => {
  const brokerKey = generateKeyPair('broker_1');
  const orchKey = generateKeyPair('agent_orch');
  const trustedKeys = {
    [brokerKey.kid]: brokerKey.publicKey,
    [orchKey.kid]: orchKey.publicKey,
  };

  const root = mintGrant({
    sub: 'user:alice@acme.io',
    actor: { id: 'agent:orchestrator', role: 'planner' },
    aud: 'mcp://finance-db',
    allow: ['db.query:*'],
    deny: ['db.query:drop'],
    constraints: { max_rows: 1000, allowed_tables: ['invoices_2026', 'customers'] },
    issuerKeyPair: brokerKey,
  });

  const leaf = attenuateGrant({
    parentGrant: root,
    delegateActor: { id: 'agent:sql-worker', role: 'reader' },
    allow: ['db.query:select'],
    constraints: { max_rows: 200, allowed_tables: ['invoices_2026'] },
    issuerKeyPair: orchKey,
  });

  const res = verifyGrantChain({
    chain: [root, leaf],
    trustedKeys,
    expectedAud: 'mcp://finance-db',
  });
  assert.equal(res.valid, true);
  assert.equal(res.leaf.grant_id, leaf.grant_id);
  assert.equal(res.leaf.act.length, 2);
});

test('attenuation rejects scope widening, dropped denies, loosened constraints, and extended exp', () => {
  const brokerKey = generateKeyPair('broker_1');
  const orchKey = generateKeyPair('agent_orch');
  const root = mintGrant({
    sub: 'user:alice@acme.io',
    actor: { id: 'agent:orchestrator', role: 'planner' },
    aud: 'mcp://finance-db',
    allow: ['db.query:select'],
    deny: ['db.query:drop'],
    constraints: { max_rows: 500, allowed_tables: ['invoices_2026'] },
    issuerKeyPair: brokerKey,
  });

  assert.throws(() =>
    attenuateGrant({
      parentGrant: root,
      delegateActor: { id: 'agent:worker', role: 'writer' },
      allow: ['db.query:delete'],
      issuerKeyPair: orchKey,
    })
  );

  assert.throws(() =>
    attenuateGrant({
      parentGrant: root,
      delegateActor: { id: 'agent:worker', role: 'reader' },
      constraints: { max_rows: 9999, allowed_tables: ['invoices_2026'] },
      issuerKeyPair: orchKey,
    })
  );

  assert.throws(() =>
    attenuateGrant({
      parentGrant: root,
      delegateActor: { id: 'agent:worker', role: 'reader' },
      exp: root.exp + 3600,
      issuerKeyPair: orchKey,
    })
  );
});

test('PolicyGate enforces rules, emits signed receipts, and detects ledger tampering', async () => {
  const brokerKey = generateKeyPair('broker_1');
  const orchKey = generateKeyPair('agent_orch');
  const gateKey = generateKeyPair('gate_1');
  const trustedKeys = {
    [brokerKey.kid]: brokerKey.publicKey,
    [orchKey.kid]: orchKey.publicKey,
  };

  const ledger = new ReceiptLedger({ gateKeyPair: gateKey });
  const gate = new PolicyGate({ aud: 'mcp://finance-db', trustedKeys, ledger });

  const root = mintGrant({
    sub: 'user:alice@acme.io',
    actor: { id: 'agent:orchestrator', role: 'planner' },
    aud: 'mcp://finance-db',
    allow: ['db.query:*'],
    deny: ['db.query:drop'],
    constraints: { max_rows: 100, allowed_tables: ['invoices_2026'] },
    issuerKeyPair: brokerKey,
  });

  const worker = attenuateGrant({
    parentGrant: root,
    delegateActor: { id: 'agent:sql-worker', role: 'reader' },
    allow: ['db.query:select'],
    constraints: { max_rows: 50, allowed_tables: ['invoices_2026'] },
    issuerKeyPair: orchKey,
  });

  const allowed = await gate.execute({
    grantChain: [root, worker],
    action: 'db.query:select',
    params: { table: 'invoices_2026', limit: 25 },
    handler: async () => ({ rows: [{ id: 1, total: 420 }] }),
  });
  assert.equal(allowed.allowed, true);
  assert.equal(allowed.receipt.decision, 'ALLOW');

  const deniedAction = await gate.execute({
    grantChain: [root, worker],
    action: 'db.query:drop',
    params: { table: 'invoices_2026' },
    handler: async () => ({ dropped: true }),
  });
  assert.equal(deniedAction.allowed, false);
  assert.equal(deniedAction.receipt.decision, 'DENY');

  const deniedConstraint = await gate.execute({
    grantChain: [root, worker],
    action: 'db.query:select',
    params: { table: 'invoices_2026', limit: 500 },
    handler: async () => ({ rows: [] }),
  });
  assert.equal(deniedConstraint.allowed, false);

  gate.revoke(worker.grant_id);
  const deniedRevoked = await gate.execute({
    grantChain: [root, worker],
    action: 'db.query:select',
    params: { table: 'invoices_2026', limit: 5 },
    handler: async () => ({ rows: [] }),
  });
  assert.equal(deniedRevoked.allowed, false);
  assert.match(deniedRevoked.reason, /revoked/i);

  const receipts = ledger.readAll();
  assert.equal(receipts.length, 4);
  assert.equal(verifyLedgerChain(receipts, { [gateKey.kid]: gateKey.publicKey }).valid, true);

  // Tamper with a single field and confirm verification fails
  const tampered = structuredClone(receipts);
  tampered[0].decision = 'DENY';
  assert.equal(verifyLedgerChain(tampered, { [gateKey.kid]: gateKey.publicKey }).valid, false);
});

test('parent-grant cascade revocation invalidates all derived child and grandchild grants', () => {
  const brokerKey = generateKeyPair('broker_1');
  const orchKey = generateKeyPair('agent_orch');
  const subOrchKey = generateKeyPair('agent_sub_orch');
  const trustedKeys = {
    [brokerKey.kid]: brokerKey.publicKey,
    [orchKey.kid]: orchKey.publicKey,
    [subOrchKey.kid]: subOrchKey.publicKey,
  };

  const root = mintGrant({
    sub: 'user:alice@acme.io',
    actor: { id: 'agent:orchestrator', role: 'planner' },
    aud: 'mcp://finance-db',
    allow: ['db.query:*'],
    issuerKeyPair: brokerKey,
  });

  const middle = attenuateGrant({
    parentGrant: root,
    delegateActor: { id: 'agent:sub-planner', role: 'planner' },
    allow: ['db.query:select'],
    issuerKeyPair: orchKey,
  });

  const leaf = attenuateGrant({
    parentGrant: middle,
    delegateActor: { id: 'agent:sql-worker', role: 'reader' },
    allow: ['db.query:select'],
    issuerKeyPair: subOrchKey,
  });

  // Revoking root invalidates the 3-hop chain at leaf
  const rootRevoked = verifyGrantChain({
    chain: [root, middle, leaf],
    trustedKeys,
    expectedAud: 'mcp://finance-db',
    revokedGrantIds: new Set([root.grant_id]),
  });
  assert.equal(rootRevoked.valid, false);
  assert.match(rootRevoked.error, new RegExp(`Grant revoked: ${root.grant_id}`));

  // Revoking intermediate grant invalidates leaf as well
  const midRevoked = verifyGrantChain({
    chain: [root, middle, leaf],
    trustedKeys,
    expectedAud: 'mcp://finance-db',
    revokedGrantIds: new Set([middle.grant_id]),
  });
  assert.equal(midRevoked.valid, false);
  assert.match(midRevoked.error, new RegExp(`Grant revoked: ${middle.grant_id}`));

  // Even if only [leaf] is checked with middle revoked via parent_grant_id check
  const leafOnlyCheck = verifyGrantChain({
    chain: [middle, leaf],
    trustedKeys: { ...trustedKeys },
    expectedAud: 'mcp://finance-db',
    revokedGrantIds: new Set([middle.grant_id]),
  });
  assert.equal(leafOnlyCheck.valid, false);
});
