import fs from 'node:fs';
import path from 'node:path';
import { signObject, verifyObject } from '../core/index.mjs';

/**
 * Persistent/in-memory revocation store with optional parent->child cascade tracking
 * and Ed25519-signed CRL generation.
 */
export class RevocationStore {
  constructor({ filePath = null } = {}) {
    this.filePath = filePath;
    this.revoked = new Map();
    this.childrenByParent = new Map();

    if (this.filePath && fs.existsSync(this.filePath)) {
      const raw = fs.readFileSync(this.filePath, 'utf8').trim();
      if (raw) {
        const parsed = JSON.parse(raw);
        for (const entry of parsed.revoked ?? []) {
          this.revoked.set(entry.grant_id, entry);
        }
      }
    }
  }

  _persist() {
    if (!this.filePath) return;
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(
      this.filePath,
      JSON.stringify({ revoked: Array.from(this.revoked.values()) }, null, 2) + '\n',
      'utf8'
    );
  }

  trackGrant(grant) {
    if (!grant?.grant_id || !grant?.parent_grant_id) return;
    if (!this.childrenByParent.has(grant.parent_grant_id)) {
      this.childrenByParent.set(grant.parent_grant_id, new Set());
    }
    this.childrenByParent.get(grant.parent_grant_id).add(grant.grant_id);
  }

  revoke(grantId, { reason = 'revoked', cascade = true, now = Math.floor(Date.now() / 1000) } = {}) {
    const queue = [grantId];
    const revokedIds = [];

    while (queue.length > 0) {
      const id = queue.shift();
      if (!this.revoked.has(id)) {
        this.revoked.set(id, {
          grant_id: id,
          revoked_at: now,
          reason,
          cascade: Boolean(cascade),
        });
      }
      revokedIds.push(id);

      if (cascade) {
        const children = this.childrenByParent.get(id);
        if (children) {
          for (const childId of children) {
            if (!revokedIds.includes(childId)) {
              queue.push(childId);
            }
          }
        }
      }
    }

    this._persist();
    return revokedIds;
  }

  isRevoked(grantId) {
    return this.revoked.has(grantId);
  }

  getRevokedIds() {
    return new Set(this.revoked.keys());
  }

  toSignedCrl(signingKeyPair, { ttlSeconds = 30, now = Math.floor(Date.now() / 1000) } = {}) {
    const crl = {
      version: '0.1',
      issuer: signingKeyPair.kid,
      issued_at: now,
      next_update: now + ttlSeconds,
      revoked: Array.from(this.revoked.values()),
    };
    crl.sig = signObject(crl, signingKeyPair.privateKey, 'sig');
    return crl;
  }
}

/**
 * Verify a signed CRL returned by GET /revocations against trusted broker public keys.
 */
export function verifyCrl(crl, trustedKeys) {
  if (!crl || typeof crl !== 'object' || !Array.isArray(crl.revoked)) {
    return { valid: false, error: 'Malformed CRL payload' };
  }
  const pubKey = trustedKeys?.[crl.issuer];
  if (!pubKey) {
    return { valid: false, error: `Unknown CRL issuer key: ${crl.issuer}` };
  }
  if (!verifyObject(crl, pubKey, 'sig')) {
    return { valid: false, error: 'Invalid CRL signature' };
  }
  const revokedIds = new Set(crl.revoked.map((entry) => entry.grant_id).filter(Boolean));
  return { valid: true, revokedIds, crl };
}

/**
 * Fetch a broker CRL endpoint, verify its Ed25519 signature, and apply revocations to a PolicyGate.
 */
export async function syncGateRevocations({ crlUrl, trustedKeys, policyGate, fetchImpl = fetch }) {
  const res = await fetchImpl(crlUrl);
  if (!res.ok) {
    throw new Error(`Failed to fetch CRL from ${crlUrl}: HTTP ${res.status}`);
  }
  const crl = await res.json();
  const checked = verifyCrl(crl, trustedKeys);
  if (!checked.valid) {
    throw new Error(`CRL verification failed: ${checked.error}`);
  }
  for (const id of checked.revokedIds) {
    policyGate.revoke(id);
  }
  return checked;
}
