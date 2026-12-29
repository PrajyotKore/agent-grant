import crypto from 'node:crypto';
import { sha256Hex, signObject, verifyObject } from '../core/crypto.mjs';
import { GENESIS_HASH } from '../core/ledger.mjs';

function stripPrefix(hashStr) {
  return hashStr.startsWith('sha256:') ? hashStr.slice(7) : hashStr;
}

function hashLeaf(receiptHashHex) {
  return crypto
    .createHash('sha256')
    .update(Buffer.concat([Buffer.from([0x00]), Buffer.from(stripPrefix(receiptHashHex), 'hex')]))
    .digest('hex');
}

function hashInternal(leftHex, rightHex) {
  return crypto
    .createHash('sha256')
    .update(
      Buffer.concat([
        Buffer.from([0x01]),
        Buffer.from(leftHex, 'hex'),
        Buffer.from(rightHex, 'hex'),
      ])
    )
    .digest('hex');
}

/**
 * Compute a domain-separated SHA-256 Merkle root over an ordered array of receipts.
 */
export function computeMerkleRoot(receipts) {
  if (!Array.isArray(receipts) || receipts.length === 0) {
    return GENESIS_HASH;
  }
  let level = receipts.map((rc) => hashLeaf(sha256Hex(rc)));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(hashInternal(left, right));
    }
    level = next;
  }
  return 'sha256:' + level[0];
}

/**
 * Generate a Merkle inclusion proof for the receipt at `index`.
 */
export function getMerkleProof(receipts, index) {
  if (!Array.isArray(receipts) || index < 0 || index >= receipts.length) {
    throw new Error(`Invalid receipt index for Merkle proof: ${index}`);
  }
  const proof = [];
  let idx = index;
  let level = receipts.map((rc) => hashLeaf(sha256Hex(rc)));

  while (level.length > 1) {
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1 < level.length ? idx + 1 : idx;
    proof.push({
      position: isRight ? 'left' : 'right',
      hash: 'sha256:' + level[siblingIdx],
    });

    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(hashInternal(left, right));
    }
    level = next;
    idx = Math.floor(idx / 2);
  }

  return proof;
}

/**
 * Verify a Merkle inclusion proof for a receipt against a known Merkle root.
 */
export function verifyMerkleProof(receipt, index, proof, expectedMerkleRoot) {
  if (!receipt || !Array.isArray(proof) || typeof expectedMerkleRoot !== 'string') {
    return false;
  }
  let current = hashLeaf(sha256Hex(receipt));
  for (const step of proof) {
    const sibling = stripPrefix(step.hash);
    if (step.position === 'left') {
      current = hashInternal(sibling, current);
    } else if (step.position === 'right') {
      current = hashInternal(current, sibling);
    } else {
      return false;
    }
  }
  return 'sha256:' + current === expectedMerkleRoot;
}

/**
 * Create an Ed25519-signed Merkle root checkpoint for external audit anchoring.
 */
export function createMerkleCheckpoint(
  receipts,
  signingKeyPair,
  { fromIndex = 0, ts = new Date().toISOString() } = {}
) {
  if (!Array.isArray(receipts) || fromIndex < 0 || fromIndex > receipts.length) {
    throw new Error('Invalid receipts slice for Merkle checkpoint');
  }
  const slice = receipts.slice(fromIndex);
  const headHash = slice.length === 0 ? GENESIS_HASH : sha256Hex(slice[slice.length - 1]);
  const checkpoint = {
    version: '0.1',
    from_index: fromIndex,
    to_index: slice.length === 0 ? fromIndex : fromIndex + slice.length - 1,
    count: slice.length,
    head_hash: headHash,
    merkle_root: computeMerkleRoot(slice),
    ts,
    issuer: signingKeyPair.kid,
  };
  checkpoint.sig = signObject(checkpoint, signingKeyPair.privateKey, 'sig');
  return checkpoint;
}

/**
 * Verify a signed Merkle checkpoint against a receipts array and trusted public keys.
 */
export function verifyMerkleCheckpoint(checkpoint, receipts, trustedKeys) {
  if (!checkpoint || typeof checkpoint !== 'object') {
    return { valid: false, error: 'Missing checkpoint object' };
  }
  const pubKey = trustedKeys?.[checkpoint.issuer];
  if (!pubKey) {
    return { valid: false, error: `Unknown checkpoint issuer: ${checkpoint.issuer}` };
  }
  if (!verifyObject(checkpoint, pubKey, 'sig')) {
    return { valid: false, error: 'Invalid checkpoint signature' };
  }
  const slice = receipts.slice(checkpoint.from_index, checkpoint.from_index + checkpoint.count);
  if (slice.length !== checkpoint.count) {
    return { valid: false, error: `Receipt count mismatch: expected ${checkpoint.count}, got ${slice.length}` };
  }
  const expectedHead = slice.length === 0 ? GENESIS_HASH : sha256Hex(slice[slice.length - 1]);
  if (checkpoint.head_hash !== expectedHead) {
    return { valid: false, error: 'Checkpoint head_hash mismatch' };
  }
  const expectedRoot = computeMerkleRoot(slice);
  if (checkpoint.merkle_root !== expectedRoot) {
    return { valid: false, error: 'Checkpoint merkle_root mismatch' };
  }
  return { valid: true, merkle_root: expectedRoot, count: slice.length };
}
