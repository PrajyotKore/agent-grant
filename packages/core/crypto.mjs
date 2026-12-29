import crypto from 'node:crypto';

export const DEFAULT_MAX_PAYLOAD_BYTES = 256 * 1024;
export const DEFAULT_MAX_JSON_DEPTH = 32;

const SENSITIVE_FIELD_NAMES = new Set([
  'password',
  'passwd',
  'secret',
  'token',
  'access_token',
  'refresh_token',
  'id_token',
  'api_key',
  'apikey',
  'authorization',
  'proxy_authorization',
  'private_key',
  'privatekey',
  'credential',
  'credentials',
  'bearer',
  'cookie',
  'set-cookie',
  'ssn',
]);

/**
 * Strictly validate raw JSON text before parsing:
 * rejects oversized payloads, excessive nesting depth, and duplicate object keys.
 */
export function parseJsonStrict(
  rawText,
  { maxBytes = DEFAULT_MAX_PAYLOAD_BYTES, maxDepth = DEFAULT_MAX_JSON_DEPTH } = {}
) {
  if (typeof rawText !== 'string') {
    throw new Error('JSON payload must be a string');
  }
  const byteLength = Buffer.byteLength(rawText, 'utf8');
  if (byteLength > maxBytes) {
    throw new Error(`Payload size ${byteLength} bytes exceeds limit of ${maxBytes} bytes`);
  }

  let pos = 0;
  const len = rawText.length;

  const skipWs = () => {
    while (pos < len) {
      const ch = rawText.charCodeAt(pos);
      if (ch === 32 || ch === 9 || ch === 10 || ch === 13) {
        pos++;
      } else {
        break;
      }
    }
  };

  const scanString = () => {
    const start = pos;
    pos++; // opening quote
    while (pos < len) {
      const ch = rawText.charCodeAt(pos);
      if (ch === 34) {
        pos++;
        return JSON.parse(rawText.slice(start, pos));
      }
      if (ch === 92) {
        pos += 2;
      } else if (ch < 32) {
        throw new Error('Invalid control character in JSON string');
      } else {
        pos++;
      }
    }
    throw new Error('Unterminated JSON string');
  };

  const scanValue = (depth) => {
    if (depth > maxDepth) {
      throw new Error(`JSON nesting depth exceeds limit of ${maxDepth}`);
    }
    skipWs();
    if (pos >= len) throw new Error('Unexpected end of JSON input');
    const ch = rawText[pos];

    if (ch === '"') {
      scanString();
      return;
    }
    if (ch === '{') {
      pos++;
      skipWs();
      const seenKeys = new Set();
      if (rawText[pos] === '}') {
        pos++;
        return;
      }
      while (true) {
        skipWs();
        if (rawText[pos] !== '"') throw new Error('Expected string key in JSON object');
        const key = scanString();
        if (seenKeys.has(key)) {
          throw new Error(`Duplicate JSON key rejected: ${key}`);
        }
        seenKeys.add(key);
        skipWs();
        if (rawText[pos] !== ':') throw new Error('Expected ":" after JSON object key');
        pos++;
        scanValue(depth + 1);
        skipWs();
        if (rawText[pos] === '}') {
          pos++;
          return;
        }
        if (rawText[pos] !== ',') throw new Error('Expected "," or "}" in JSON object');
        pos++;
      }
    }
    if (ch === '[') {
      pos++;
      skipWs();
      if (rawText[pos] === ']') {
        pos++;
        return;
      }
      while (true) {
        scanValue(depth + 1);
        skipWs();
        if (rawText[pos] === ']') {
          pos++;
          return;
        }
        if (rawText[pos] !== ',') throw new Error('Expected "," or "]" in JSON array');
        pos++;
      }
    }
    if (ch === 't' && rawText.startsWith('true', pos)) {
      pos += 4;
      return;
    }
    if (ch === 'f' && rawText.startsWith('false', pos)) {
      pos += 5;
      return;
    }
    if (ch === 'n' && rawText.startsWith('null', pos)) {
      pos += 4;
      return;
    }
    const numMatch = rawText.slice(pos).match(/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/);
    if (numMatch) {
      pos += numMatch[0].length;
      return;
    }
    throw new Error(`Unexpected token at position ${pos}`);
  };

  scanValue(0);
  skipWs();
  if (pos !== len) {
    throw new Error(`Unexpected trailing data at position ${pos}`);
  }
  return JSON.parse(rawText);
}

/**
 * Deterministically serialize any JSON-compatible value with sorted object keys.
 * Enforces bounded depth and rejects non-finite numbers.
 */
export function canonicalJson(
  value,
  { maxDepth = DEFAULT_MAX_JSON_DEPTH, maxBytes = DEFAULT_MAX_PAYLOAD_BYTES } = {},
  _depth = 0
) {
  if (_depth > maxDepth) {
    throw new Error(`Object depth exceeds limit of ${maxDepth}`);
  }
  if (typeof value === 'number' && !Number.isFinite(value)) {
    throw new Error('Non-finite numbers are not allowed in canonical JSON');
  }
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  let out;
  if (Array.isArray(value)) {
    out = '[' + value.map((item) => canonicalJson(item, { maxDepth, maxBytes }, _depth + 1)).join(',') + ']';
  } else {
    const keys = Object.keys(value).sort();
    out =
      '{' +
      keys
        .map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k], { maxDepth, maxBytes }, _depth + 1))
        .join(',') +
      '}';
  }
  if (_depth === 0 && Buffer.byteLength(out, 'utf8') > maxBytes) {
    throw new Error(`Canonical JSON exceeds limit of ${maxBytes} bytes`);
  }
  return out;
}

export function sha256Hex(input) {
  const buf = typeof input === 'string' || Buffer.isBuffer(input) ? input : canonicalJson(input);
  return 'sha256:' + crypto.createHash('sha256').update(buf).digest('hex');
}

/**
 * Redact sensitive fields and inline bearer tokens while preserving a deterministic
 * commitment digest so request_sha256 remains verifiable without leaking raw secrets.
 */
export function redactSecrets(value, extraKeys = []) {
  const sensitive = new Set(SENSITIVE_FIELD_NAMES);
  for (const k of extraKeys) {
    sensitive.add(String(k).toLowerCase());
  }

  const walk = (node) => {
    if (node === null || node === undefined) return node;
    if (typeof node === 'string') {
      if (/^bearer\s+\S+/i.test(node.trim())) {
        return `[REDACTED:${sha256Hex(node).slice(7, 19)}]`;
      }
      return node;
    }
    if (typeof node !== 'object') return node;
    if (Array.isArray(node)) return node.map(walk);

    const out = {};
    for (const [k, v] of Object.entries(node)) {
      if (sensitive.has(k.toLowerCase())) {
        out[k] = `[REDACTED:${sha256Hex(typeof v === 'string' ? v : canonicalJson(v)).slice(7, 19)}]`;
      } else {
        out[k] = walk(v);
      }
    }
    return out;
  };

  return walk(value);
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
  let payload;
  try {
    payload = Buffer.from(canonicalJson(clone), 'utf8');
  } catch {
    return false;
  }
  const sigBytes = Buffer.from(rawSig.slice('ed25519:'.length), 'base64');
  try {
    return crypto.verify(null, payload, publicKeyPem, sigBytes);
  } catch {
    return false;
  }
}

export function signWebhookHmac(payload, secret) {
  const body = typeof payload === 'string' ? payload : canonicalJson(payload);
  return 'hmac-sha256:' + crypto.createHmac('sha256', secret).update(body).digest('hex');
}

export function verifyWebhookHmac(payload, headerSig, secret) {
  if (typeof headerSig !== 'string' || !headerSig.startsWith('hmac-sha256:')) {
    return false;
  }
  const expected = signWebhookHmac(payload, secret);
  const a = Buffer.from(headerSig, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
