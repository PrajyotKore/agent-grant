import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPair } from '../../core/index.mjs';
import {
  JsonlLedgerBackend,
  SqliteLedgerBackend,
  isSqliteSupported,
  ReceiptLedger,
  verifyLedgerChain,
  computeMerkleRoot,
  getMerkleProof,
  verifyMerkleProof,
  createMerkleCheckpoint,
  verifyMerkleCheckpoint,
} from '../index.mjs';

function populateReceipts(ledger, count = 5) {
  for (let i = 0; i < count; i++) {
    ledger.append({
      grantId: `gr_${i}`,
      sub: 'user:alice@acme.io',
      actorChain: ['user:alice@acme.io', 'agent:worker'],
      action: i % 2 === 0 ? 'db.query:select' : 'db.query:drop',
      requestPayload: { seq: i },
      responsePayload: { ok: i % 2 === 0 },
      decision: i % 2 === 0 ? 'ALLOW' : 'DENY',
      reason: i % 2 === 0 ? 'ok' : 'denied',
    });
  }
}

test('JsonlLedgerBackend supports portable JSONL export/import and Merkle root checkpoints', () => {
  const gateKey = generateKeyPair('gate_ledger_1');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-grant-jsonl-'));
  const jsonlPath = path.join(tmpDir, 'receipts.jsonl');

  try {
    const backend = new JsonlLedgerBackend({ filePath: jsonlPath });
    const ledger = new ReceiptLedger({ backend, gateKeyPair: gateKey });
    populateReceipts(ledger, 5);

    const receipts = ledger.readAll();
    assert.equal(receipts.length, 5);
    assert.equal(
      verifyLedgerChain(receipts, { [gateKey.kid]: gateKey.publicKey }).valid,
      true
    );

    const exported = ledger.exportJsonl();
    const reimported = new JsonlLedgerBackend();
    assert.equal(reimported.importJsonl(exported), 5);
    assert.deepEqual(reimported.readAll(), receipts);

    // Merkle root checkpoint & inclusion proofs
    const checkpoint = createMerkleCheckpoint(receipts, gateKey);
    const cpCheck = verifyMerkleCheckpoint(checkpoint, receipts, {
      [gateKey.kid]: gateKey.publicKey,
    });
    assert.equal(cpCheck.valid, true);
    assert.equal(cpCheck.count, 5);
    assert.equal(cpCheck.merkle_root, computeMerkleRoot(receipts));

    for (let i = 0; i < receipts.length; i++) {
      const proof = getMerkleProof(receipts, i);
      assert.equal(
        verifyMerkleProof(receipts[i], i, proof, checkpoint.merkle_root),
        true
      );
    }

    // Tampered receipt fails Merkle inclusion proof & checkpoint verification
    const tampered = structuredClone(receipts);
    tampered[2].decision = 'DENY';
    const proof2 = getMerkleProof(receipts, 2);
    assert.equal(
      verifyMerkleProof(tampered[2], 2, proof2, checkpoint.merkle_root),
      false
    );
    assert.equal(
      verifyMerkleCheckpoint(checkpoint, tampered, { [gateKey.kid]: gateKey.publicKey }).valid,
      false
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('SqliteLedgerBackend persists receipts transactionally and exports valid JSONL', async (t) => {
  if (!(await isSqliteSupported())) {
    t.skip('node:sqlite is not available on this Node.js version');
    return;
  }

  const gateKey = generateKeyPair('gate_sqlite_1');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-grant-sqlite-'));
  const dbPath = path.join(tmpDir, 'ledger.sqlite');

  const backend = await SqliteLedgerBackend.create({ filePath: dbPath });
  try {
    const ledger = new ReceiptLedger({ backend, gateKeyPair: gateKey });
    populateReceipts(ledger, 4);

    const receipts = ledger.readAll();
    assert.equal(receipts.length, 4);
    assert.equal(
      verifyLedgerChain(receipts, { [gateKey.kid]: gateKey.publicKey }).valid,
      true
    );

    const exported = ledger.exportJsonl();
    assert.equal(exported.trim().split('\n').length, 4);
  } finally {
    backend.close();
  }

  // Reopen SQLite database from disk and verify persistence
  const reopened = await SqliteLedgerBackend.create({ filePath: dbPath });
  try {
    const persisted = reopened.readAll();
    assert.equal(persisted.length, 4);
    assert.equal(
      verifyLedgerChain(persisted, { [gateKey.kid]: gateKey.publicKey }).valid,
      true
    );
  } finally {
    reopened.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
