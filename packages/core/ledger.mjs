import fs from 'node:fs';
import path from 'node:path';
import { randomId, sha256Hex, signObject, verifyObject } from './crypto.mjs';

export const GENESIS_HASH = 'sha256:' + '0'.repeat(64);

/**
 * Append-only, Ed25519-signed, SHA-256 hash-chained receipt ledger.
 * Stores receipts as JSONL so auditors can verify offline with no running service.
 */
export class ReceiptLedger {
  constructor({ filePath, gateKeyPair, backend = null }) {
    this.filePath = filePath;
    this.gateKeyPair = gateKeyPair;
    this.backend = backend;
    if (!this.backend && filePath) {
      fs.mkdirSync(path.dirname(filePath), { recursive: true });
      if (!fs.existsSync(filePath)) {
        fs.writeFileSync(filePath, '', 'utf8');
      }
    }
    this.inMemory = [];
  }

  readAll() {
    if (this.backend) return this.backend.readAll();
    if (!this.filePath) return [...this.inMemory];
    const raw = fs.readFileSync(this.filePath, 'utf8').trim();
    if (!raw) return [];
    return raw.split('\n').map((line) => JSON.parse(line));
  }

  exportJsonl() {
    if (this.backend?.exportJsonl) return this.backend.exportJsonl();
    const all = this.readAll();
    return all.map((rc) => JSON.stringify(rc)).join('\n') + (all.length ? '\n' : '');
  }

  append({
    grantId,
    sub,
    actorChain,
    action,
    requestPayload,
    responsePayload,
    decision,
    reason,
    approverId = null,
    ts = new Date().toISOString(),
  }) {
    const existing = this.readAll();
    const prevHash = existing.length === 0
      ? GENESIS_HASH
      : sha256Hex(existing[existing.length - 1]);

    const receipt = {
      version: '0.1',
      receipt_id: randomId('rc'),
      prev_hash: prevHash,
      grant_id: grantId,
      sub,
      actor_chain: actorChain,
      action,
      request_sha256: sha256Hex(requestPayload ?? null),
      response_sha256: sha256Hex(responsePayload ?? null),
      decision,
      reason,
      ts,
      gate_id: this.gateKeyPair.kid,
      ...(approverId ? { approver_id: approverId } : {}),
    };
    receipt.gate_sig = signObject(receipt, this.gateKeyPair.privateKey, 'gate_sig');

    if (this.backend) {
      this.backend.appendReceipt(receipt);
    } else if (this.filePath) {
      fs.appendFileSync(this.filePath, JSON.stringify(receipt) + '\n', 'utf8');
    } else {
      this.inMemory.push(receipt);
    }
    return receipt;
  }
}

/**
 * Verify integrity of an entire receipt ledger against trusted gate public keys.
 */
export function verifyLedgerChain(receipts, trustedGateKeys) {
  if (!Array.isArray(receipts)) {
    return { valid: false, error: 'Receipts must be an array' };
  }
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < receipts.length; i++) {
    const rc = receipts[i];
    if (rc.prev_hash !== expectedPrev) {
      return { valid: false, index: i, receipt_id: rc.receipt_id, error: `Hash chain break at index ${i}` };
    }
    const pubKey = trustedGateKeys[rc.gate_id];
    if (!pubKey) {
      return { valid: false, index: i, receipt_id: rc.receipt_id, error: `Unknown gate key: ${rc.gate_id}` };
    }
    if (!verifyObject(rc, pubKey, 'gate_sig')) {
      return { valid: false, index: i, receipt_id: rc.receipt_id, error: `Invalid gate_sig on ${rc.receipt_id}` };
    }
    expectedPrev = sha256Hex(rc);
  }
  return { valid: true, count: receipts.length, head_hash: expectedPrev };
}

/**
 * Export receipts into a simplified OCSF-aligned JSON array for SIEM ingestion.
 */
export function exportOcsf(receipts) {
  return receipts.map((rc) => ({
    class_uid: 6003,
    class_name: 'API Activity',
    activity_name: rc.action,
    time: rc.ts,
    status: rc.decision === 'ALLOW' ? 'Success' : 'Failure',
    message: rc.reason,
    actor: {
      user: { uid: rc.sub },
      session: { uid: rc.grant_id },
      agent_chain: rc.actor_chain,
    },
    record_integrity: {
      receipt_id: rc.receipt_id,
      prev_hash: rc.prev_hash,
      request_sha256: rc.request_sha256,
      response_sha256: rc.response_sha256,
      gate_id: rc.gate_id,
      gate_sig: rc.gate_sig,
    },
  }));
}
