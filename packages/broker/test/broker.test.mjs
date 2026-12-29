import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateKeyPair,
  attenuateGrant,
  PolicyGate,
  ReceiptLedger,
  verifyLedgerChain,
} from '../../core/index.mjs';
import {
  loadPersistentKeyRing,
  loadPersistentGateKey,
  signJwt,
  verifyJwt,
  RevocationStore,
  verifyCrl,
  syncGateRevocations,
  createBrokerServer,
} from '../index.mjs';

test('persistent key loader fails without config and loads deterministically from file or env', () => {
  assert.throws(
    () => loadPersistentKeyRing({ env: {} }),
    /Persistent key configuration required/
  );

  const kp1 = generateKeyPair('broker_v1');
  const kp2 = generateKeyPair('broker_v2');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-grant-keys-'));
  const keyFile = path.join(tmpDir, 'broker-ring.json');

  try {
    fs.writeFileSync(
      keyFile,
      JSON.stringify({ activeKid: 'broker_v2', keys: [kp1, kp2] }),
      'utf8'
    );

    const ringA = loadPersistentKeyRing({ keyPath: keyFile });
    const ringB = loadPersistentKeyRing({ keyPath: keyFile });
    assert.equal(ringA.activeKid, 'broker_v2');
    assert.equal(ringA.activeKey.publicKey, ringB.activeKey.publicKey);
    assert.equal(ringA.keys.size, 2);
    assert.equal(ringA.getWellKnownPayload().keys[1].kty, 'OKP');
    assert.equal(ringA.getWellKnownPayload().keys[1].crv, 'Ed25519');

    // Env var single key (deriving publicKey from privateKey)
    const gateEnv = {
      AGENT_GRANT_GATE_KID: 'gate_env_1',
      AGENT_GRANT_GATE_PRIVATE_KEY: kp1.privateKey.replace(/\n/g, '\\n'),
    };
    const gateKey = loadPersistentGateKey({ env: gateEnv });
    assert.equal(gateKey.kid, 'gate_env_1');
    assert.equal(gateKey.publicKey, kp1.publicKey);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('verifyJwt supports EdDSA and RS256 and rejects expired or tampered tokens', () => {
  const edKeys = generateKeyPair('oidc_ed_1');
  const rsaKeys = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const now = 1767000000;
  const edJwt = signJwt(
    { sub: 'alice', email: 'alice@acme.io', iss: 'https://idp.acme.io', aud: 'agent-grant', exp: now + 300 },
    { privateKey: edKeys.privateKey, kid: 'oidc_ed_1', alg: 'EdDSA' }
  );
  const rsaJwt = signJwt(
    { sub: 'bob', iss: 'https://idp.acme.io', aud: 'agent-grant', exp: now + 300 },
    { privateKey: rsaKeys.privateKey, kid: 'oidc_rsa_1', alg: 'RS256' }
  );

  const trustedOidc = {
    oidc_ed_1: edKeys.publicKey,
    oidc_rsa_1: rsaKeys.publicKey,
  };

  assert.equal(
    verifyJwt(edJwt, { keys: trustedOidc, issuer: 'https://idp.acme.io', audience: 'agent-grant', now }).valid,
    true
  );
  assert.equal(
    verifyJwt(rsaJwt, { keys: trustedOidc, issuer: 'https://idp.acme.io', audience: 'agent-grant', now }).valid,
    true
  );

  // Tampered payload
  const parts = edJwt.split('.');
  const fakePayload = Buffer.from(JSON.stringify({ sub: 'admin', exp: now + 300 })).toString('base64url');
  assert.equal(verifyJwt(`${parts[0]}.${fakePayload}.${parts[2]}`, { keys: trustedOidc, now }).valid, false);

  // Expired beyond clock skew
  assert.equal(verifyJwt(edJwt, { keys: trustedOidc, now: now + 400 }).valid, false);
});

test('broker OIDC-to-grant exchange, JWKS discovery, and mid-run CRL revocation stop active worker', async () => {
  const brokerKeyV1 = generateKeyPair('broker_2025_12');
  const brokerKeyV2 = generateKeyPair('broker_2026_01');
  const orchKey = generateKeyPair('agent_orchestrator');
  const gateKey = generateKeyPair('mcp_gate_finance');
  const oidcIdpKey = generateKeyPair('idp_key_1');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-grant-broker-'));
  const revocationsFile = path.join(tmpDir, 'revocations.json');

  const keyRing = loadPersistentKeyRing({
    keys: {
      activeKid: brokerKeyV2.kid,
      keys: [brokerKeyV1, brokerKeyV2],
    },
  });

  const revocationStore = new RevocationStore({ filePath: revocationsFile });
  const brokerServer = createBrokerServer({
    keyRing,
    oidcKeys: { [oidcIdpKey.kid]: oidcIdpKey.publicKey },
    oidcIssuer: 'https://idp.acme.io',
    oidcAudience: 'agent-grant-broker',
    revocationStore,
    crlTtlSeconds: 15,
  });

  await new Promise((resolve) => brokerServer.listen(0, '127.0.0.1', resolve));
  const { port } = brokerServer.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Fetch public keys via /.well-known/agent-grant-keys.json
    const jwksRes = await fetch(`${baseUrl}/.well-known/agent-grant-keys.json`);
    assert.equal(jwksRes.status, 200);
    const jwks = await jwksRes.json();
    assert.equal(jwks.active_kid, brokerKeyV2.kid);
    assert.equal(jwks.keys.length, 2);

    const trustedKeys = {
      ...jwks.public_keys,
      [orchKey.kid]: orchKey.publicKey,
    };

    // 2. Reject invalid/missing OIDC token
    const unauthMint = await fetch(`${baseUrl}/grants/mint`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        aud: 'mcp://finance-db',
        actor: { id: 'agent:orchestrator', role: 'planner' },
        allow: ['db.query:*'],
      }),
    });
    assert.equal(unauthMint.status, 401);

    // 3. Exchange valid OIDC JWT for short-lived root grant
    const now = Math.floor(Date.now() / 1000);
    const userJwt = signJwt(
      {
        sub: 'alice-uid',
        email: 'alice@acme.io',
        iss: 'https://idp.acme.io',
        aud: 'agent-grant-broker',
        exp: now + 300,
      },
      { privateKey: oidcIdpKey.privateKey, kid: oidcIdpKey.kid, alg: 'EdDSA' }
    );

    const mintRes = await fetch(`${baseUrl}/grants/mint`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${userJwt}`,
      },
      body: JSON.stringify({
        aud: 'mcp://finance-db',
        actor: { id: 'agent:orchestrator', role: 'planner' },
        allow: ['db.query:*'],
        deny: ['db.query:drop'],
        constraints: { max_rows: 500, allowed_tables: ['invoices_2026', 'vendors'] },
        ttlSeconds: 7200, // should be clamped to maxTtlSeconds (900)
      }),
    });
    assert.equal(mintRes.status, 201);
    const minted = await mintRes.json();
    const rootGrant = minted.grant;
    assert.equal(rootGrant.sub, 'user:alice@acme.io');
    assert.equal(rootGrant.issuer, brokerKeyV2.kid);
    assert.ok(rootGrant.exp - rootGrant.iat <= 900);

    // 4. Orchestrator attenuates to worker grant (unknown to broker)
    const workerGrant = attenuateGrant({
      parentGrant: rootGrant,
      delegateActor: { id: 'agent:sql-worker', role: 'reader' },
      allow: ['db.query:select'],
      constraints: { max_rows: 50, allowed_tables: ['invoices_2026'] },
      issuerKeyPair: orchKey,
    });

    const ledger = new ReceiptLedger({ gateKeyPair: gateKey });
    const policyGate = new PolicyGate({
      aud: 'mcp://finance-db',
      trustedKeys,
      ledger,
    });

    // Worker succeeds before revocation
    const beforeRevoke = await policyGate.execute({
      grantChain: [rootGrant, workerGrant],
      action: 'db.query:select',
      params: { table: 'invoices_2026', limit: 10 },
      handler: async () => ({ rows: [{ id: 'INV-1' }] }),
    });
    assert.equal(beforeRevoke.allowed, true);

    // 5. Revoke root grant at broker mid-run
    const revokeRes = await fetch(`${baseUrl}/grants/revoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        grant_id: rootGrant.grant_id,
        reason: 'session_terminated',
        cascade: true,
      }),
    });
    assert.equal(revokeRes.status, 200);
    const revokeJson = await revokeRes.json();
    assert.equal(revokeJson.revoked, true);

    // 6. Fetch signed CRL with Cache-Control and sync into PolicyGate
    const crlRes = await fetch(`${baseUrl}/revocations`);
    assert.equal(crlRes.status, 200);
    assert.equal(crlRes.headers.get('cache-control'), 'public, max-age=15');
    const crl = await crlRes.json();
    const crlCheck = verifyCrl(crl, jwks.public_keys);
    assert.equal(crlCheck.valid, true);
    assert.equal(crlCheck.revokedIds.has(rootGrant.grant_id), true);

    await syncGateRevocations({
      crlUrl: `${baseUrl}/revocations`,
      trustedKeys: jwks.public_keys,
      policyGate,
    });

    // 7. Active worker holding attenuated child grant is immediately blocked mid-run
    const afterRevoke = await policyGate.execute({
      grantChain: [rootGrant, workerGrant],
      action: 'db.query:select',
      params: { table: 'invoices_2026', limit: 10 },
      handler: async () => ({ rows: [{ id: 'INV-2' }] }),
    });
    assert.equal(afterRevoke.allowed, false);
    assert.match(afterRevoke.reason, new RegExp(`Grant revoked: ${rootGrant.grant_id}`));

    // Confirm revocations persisted to disk across restart
    const reloadedStore = new RevocationStore({ filePath: revocationsFile });
    assert.equal(reloadedStore.isRevoked(rootGrant.grant_id), true);

    // Confirm signed receipts ledger is intact
    const receipts = ledger.readAll();
    assert.equal(receipts.length, 2);
    assert.equal(
      verifyLedgerChain(receipts, { [gateKey.kid]: gateKey.publicKey }).valid,
      true
    );
  } finally {
    brokerServer.closeAllConnections?.();
    brokerServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
