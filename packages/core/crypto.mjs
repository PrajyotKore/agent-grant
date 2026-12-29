import crypto from 'node:crypto';

/**
 * Deterministically serialize any JSON-compatible value with sorted object keys.
 * Ensures signatures and hashes are invariant across key insertion order.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalJson).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

export function sha256Hex(input) {
  const buf = typeof input === 'string' || Buffer.isBuffer(input) ? input : canonicalJson(input);
  return 'sha256:' + crypto.createHash('sha256').update(buf).digest('hex');
}

export function randomId(prefix) {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

/**
 * Generate an Ed25519 key pair encoded as PEM strings.
 */
export function generateKeyPair(kid = randomId('key')) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { kid, publicKey, privateKey };
}

/**
 * Sign a canonical JSON object (excluding any specified signature field).
 */
export function signObject(obj, privateKeyPem, sigField = 'sig') {
  const clone = { ...obj };
  delete clone[sigField];
  const payload = Buffer.from(canonicalJson(clone), 'utf8');
  const signature = crypto.sign(null, payload, privateKeyPem);
  return 'ed25519:' + signature.toString('base64');
}

/**
 * Verify an Ed25519 signature over a canonical JSON object.
 */
export function verifyObject(obj, publicKeyPem, sigField = 'sig') {
  const rawSig = obj?.[sigField];
  if (typeof rawSig !== 'string' || !rawSig.startsWith('ed25519:')) {
    return false;
  }
  const clone = { ...obj };
  delete clone[sigField];
  const payload = Buffer.from(canonicalJson(clone), 'utf8');
  const sigBytes = Buffer.from(rawSig.slice('ed25519:'.length), 'base64');
  try {
    return crypto.verify(null, payload, publicKeyPem, sigBytes);
  } catch {
    return false;
  }
}
