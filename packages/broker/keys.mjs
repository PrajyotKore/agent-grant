import crypto from 'node:crypto';
import fs from 'node:fs';

function normalizePem(raw) {
  return String(raw).replace(/\\n/g, '\n');
}

function derivePublicKeyPem(privateKeyPem) {
  const keyObj = crypto.createPrivateKey(privateKeyPem);
  return crypto.createPublicKey(keyObj).export({ type: 'spki', format: 'pem' });
}

export function publicKeyToJwk(publicKeyPem, kid) {
  const jwk = crypto.createPublicKey(publicKeyPem).export({ format: 'jwk' });
  return {
    ...jwk,
    kid,
    alg: 'EdDSA',
    use: 'sig',
  };
}

function normalizeEntry(entry) {
  if (!entry || typeof entry !== 'object') {
    throw new Error('Invalid key entry: expected object with kid and privateKey');
  }
  const kid = entry.kid;
  if (!kid || typeof kid !== 'string') {
    throw new Error('Invalid key entry: missing kid');
  }
  if (!entry.privateKey || typeof entry.privateKey !== 'string') {
    throw new Error(`Invalid key entry (${kid}): missing privateKey`);
  }
  const privateKey = normalizePem(entry.privateKey);
  const publicKey = entry.publicKey
    ? normalizePem(entry.publicKey)
    : derivePublicKeyPem(privateKey);

  return {
    kid,
    privateKey,
    publicKey,
    jwk: publicKeyToJwk(publicKey, kid),
  };
}

function parseRawKeySpec(raw) {
  if (Array.isArray(raw)) {
    const entries = raw.map(normalizeEntry);
    if (entries.length === 0) throw new Error('Key ring array is empty');
    return { activeKid: entries[0].kid, entries };
  }
  if (raw && Array.isArray(raw.keys)) {
    const entries = raw.keys.map(normalizeEntry);
    if (entries.length === 0) throw new Error('Key ring keys[] is empty');
    const activeKid = raw.activeKid ?? raw.active_kid ?? entries[0].kid;
    return { activeKid, entries };
  }
  const single = normalizeEntry(raw);
  return { activeKid: single.kid, entries: [single] };
}

/**
 * Load persistent Ed25519 key ring from explicit path/config or environment variables.
 * Fails fast if no persistent key material is configured (never generates random keys).
 */
export function loadPersistentKeyRing({
  keyPath,
  keys,
  activeKid,
  env = process.env,
  prefix = 'AGENT_GRANT_BROKER',
} = {}) {
  let spec;

  if (keys) {
    spec = parseRawKeySpec(keys);
    if (activeKid) spec.activeKid = activeKid;
  } else if (keyPath) {
    const parsed = JSON.parse(fs.readFileSync(keyPath, 'utf8'));
    spec = parseRawKeySpec(parsed);
    if (activeKid) spec.activeKid = activeKid;
  } else if (env[`${prefix}_KEYS_JSON`]) {
    spec = parseRawKeySpec(JSON.parse(env[`${prefix}_KEYS_JSON`]));
  } else if (env[`${prefix}_KEY_JSON`]) {
    spec = parseRawKeySpec(JSON.parse(env[`${prefix}_KEY_JSON`]));
  } else if (env[`${prefix}_KEY_FILE`]) {
    const parsed = JSON.parse(fs.readFileSync(env[`${prefix}_KEY_FILE`], 'utf8'));
    spec = parseRawKeySpec(parsed);
  } else if (env[`${prefix}_PRIVATE_KEY`]) {
    spec = parseRawKeySpec({
      kid: env[`${prefix}_KID`] || `${prefix.toLowerCase()}_default`,
      privateKey: env[`${prefix}_PRIVATE_KEY`],
      publicKey: env[`${prefix}_PUBLIC_KEY`],
    });
  } else {
    throw new Error(
      `Persistent key configuration required. Provide --key or set ${prefix}_KEY_FILE / ${prefix}_KEY_JSON / ${prefix}_PRIVATE_KEY.`
    );
  }

  const keyMap = new Map();
  for (const entry of spec.entries) {
    keyMap.set(entry.kid, entry);
  }

  const activeKey = keyMap.get(spec.activeKid);
  if (!activeKey) {
    throw new Error(`Active kid "${spec.activeKid}" not found in loaded key ring`);
  }

  return {
    activeKid: activeKey.kid,
    activeKey,
    keys: keyMap,
    getPublicKeysMap() {
      const out = {};
      for (const [kid, entry] of keyMap.entries()) {
        out[kid] = entry.publicKey;
      }
      return out;
    },
    getWellKnownPayload() {
      const jwkList = [];
      const publicKeys = {};
      for (const entry of keyMap.values()) {
        jwkList.push({
          ...entry.jwk,
          pem: entry.publicKey,
        });
        publicKeys[entry.kid] = entry.publicKey;
      }
      return {
        version: '0.1',
        active_kid: activeKey.kid,
        keys: jwkList,
        public_keys: publicKeys,
      };
    },
  };
}

/**
 * Load a single persistent gate key pair from file or AGENT_GRANT_GATE_* env vars.
 */
export function loadPersistentGateKey({ keyPath, env = process.env } = {}) {
  const ring = loadPersistentKeyRing({
    keyPath,
    env,
    prefix: 'AGENT_GRANT_GATE',
  });
  return ring.activeKey;
}
