import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyGrantChain, verifyLedgerChain } from '../index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsDir = path.resolve(__dirname, '../../../spec/vectors');

function loadVector(filename) {
  return JSON.parse(fs.readFileSync(path.join(vectorsDir, filename), 'utf8'));
}

test('spec vector: valid-two-hop-chain.json', () => {
  const vec = loadVector('valid-two-hop-chain.json');
  const res = verifyGrantChain({
    chain: vec.chain,
    trustedKeys: vec.trustedKeys,
    expectedAud: vec.expectedAud,
    now: vec.now,
  });
  assert.equal(res.valid, vec.expected.valid);
  assert.equal(res.leaf.grant_id, vec.expected.leafGrantId);
});

for (const filename of ['expired-grant.json', 'widened-scope.json']) {
  test(`spec vector: ${filename}`, () => {
    const vec = loadVector(filename);
    const res = verifyGrantChain({
      chain: vec.chain,
      trustedKeys: vec.trustedKeys,
      expectedAud: vec.expectedAud,
      now: vec.now,
    });
    assert.equal(res.valid, vec.expected.valid);
    assert.ok(
      res.error.includes(vec.expected.errorContains),
      `Expected error to include "${vec.expected.errorContains}", got "${res.error}"`
    );
  });
}

test('spec vector: valid-ledger.json', () => {
  const vec = loadVector('valid-ledger.json');
  const res = verifyLedgerChain(vec.receipts, vec.trustedGateKeys);
  assert.equal(res.valid, vec.expected.valid);
  assert.equal(res.count, vec.expected.count);
  assert.equal(res.head_hash, vec.expected.head_hash);
});

test('spec vector: tampered-receipt.json', () => {
  const vec = loadVector('tampered-receipt.json');
  const res = verifyLedgerChain(vec.receipts, vec.trustedGateKeys);
  assert.equal(res.valid, vec.expected.valid);
  assert.ok(
    res.error.includes(vec.expected.errorContains),
    `Expected error to include "${vec.expected.errorContains}", got "${res.error}"`
  );
});
