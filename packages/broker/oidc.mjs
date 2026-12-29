import crypto from 'node:crypto';
import { parseJsonStrict } from '../core/index.mjs';

function decodeBase64UrlJson(segment) {
  const json = Buffer.from(segment, 'base64url').toString('utf8');
  return parseJsonStrict(json);
}

function toVerifyKeyObject(keyInput) {
  if (keyInput instanceof crypto.KeyObject) return keyInput;
  if (typeof keyInput === 'string') {
    return crypto.createPublicKey(keyInput);
  }
  if (keyInput && typeof keyInput === 'object') {
    return crypto.createPublicKey({ key: keyInput, format: 'jwk' });
  }
  throw new Error('Unsupported OIDC verification key format');
}

function verifySignature(alg, signingInput, sigBytes, keyEntry) {
  if (alg === 'HS256') {
    if (typeof keyEntry !== 'string' && !Buffer.isBuffer(keyEntry)) {
      return false;
    }
    const expected = crypto.createHmac('sha256', keyEntry).update(signingInput).digest();
    if (expected.length !== sigBytes.length) return false;
    return crypto.timingSafeEqual(expected, sigBytes);
  }

  const keyObj = toVerifyKeyObject(keyEntry);
  const payload = Buffer.from(signingInput, 'utf8');

  if (alg === 'EdDSA') {
    return crypto.verify(null, payload, keyObj, sigBytes);
  }
  if (alg === 'RS256') {
    return crypto.verify('sha256', payload, keyObj, sigBytes);
  }
  if (alg === 'ES256') {
    return crypto.verify(
      'sha256',
      payload,
      { key: keyObj, dsaEncoding: 'ieee-p1363' },
      sigBytes
    );
  }
  return false;
}

/**
 * Verify a compact JWS OIDC/JWT token (EdDSA, RS256, ES256, or HS256)
 * using Node's built-in crypto with zero runtime dependencies.
 */
export function verifyJwt(
  token,
  { keys = {}, issuer, audience, now = Math.floor(Date.now() / 1000), clockSkewSeconds = 30 } = {}
) {
  if (typeof token !== 'string' || !token.trim()) {
    return { valid: false, error: 'Missing bearer/OIDC token' };
  }

  const parts = token.trim().split('.');
  if (parts.length !== 3) {
    return { valid: false, error: 'Malformed JWT: expected 3 segments' };
  }

  let header;
  let claims;
  try {
    header = decodeBase64UrlJson(parts[0]);
    claims = decodeBase64UrlJson(parts[1]);
  } catch {
    return { valid: false, error: 'Malformed JWT: invalid base64url JSON' };
  }

  const alg = header?.alg;
  if (!alg || alg === 'none' || !['EdDSA', 'RS256', 'ES256', 'HS256'].includes(alg)) {
    return { valid: false, error: `Unsupported or disallowed JWT alg: ${alg}` };
  }

  const keyIds = Object.keys(keys);
  const keyEntry = header.kid
    ? keys[header.kid]
    : keyIds.length === 1
      ? keys[keyIds[0]]
      : undefined;

  if (!keyEntry) {
    return { valid: false, error: `Unknown OIDC signing key: ${header.kid ?? 'missing kid'}` };
  }

  let sigOk = false;
  try {
    const sigBytes = Buffer.from(parts[2], 'base64url');
    sigOk = verifySignature(alg, `${parts[0]}.${parts[1]}`, sigBytes, keyEntry);
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    return { valid: false, error: 'Invalid OIDC token signature' };
  }

  if (typeof claims.exp !== 'number') {
    return { valid: false, error: 'OIDC token missing numeric exp claim' };
  }
  if (claims.exp + clockSkewSeconds <= now) {
    return { valid: false, error: 'OIDC token expired' };
  }
  if (typeof claims.nbf === 'number' && claims.nbf - clockSkewSeconds > now) {
    return { valid: false, error: 'OIDC token not yet valid (nbf)' };
  }
  if (issuer && claims.iss !== issuer) {
    return { valid: false, error: `OIDC issuer mismatch: ${claims.iss}` };
  }
  if (audience) {
    const audList = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!audList.includes(audience)) {
      return { valid: false, error: `OIDC audience mismatch: ${claims.aud}` };
    }
  }
  if (!claims.sub || typeof claims.sub !== 'string') {
    return { valid: false, error: 'OIDC token missing sub claim' };
  }

  return { valid: true, header, claims };
}

/**
 * Helper to create a signed JWT (primarily for testing and local OIDC mocks).
 */
export function signJwt(claims, { privateKey, kid, alg = 'EdDSA', header = {} }) {
  const fullHeader = { typ: 'JWT', alg, ...(kid ? { kid } : {}), ...header };
  const h = Buffer.from(JSON.stringify(fullHeader), 'utf8').toString('base64url');
  const p = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
  const signingInput = `${h}.${p}`;

  let sigBytes;
  if (alg === 'EdDSA') {
    sigBytes = crypto.sign(null, Buffer.from(signingInput, 'utf8'), privateKey);
  } else if (alg === 'RS256') {
    sigBytes = crypto.sign('sha256', Buffer.from(signingInput, 'utf8'), privateKey);
  } else if (alg === 'ES256') {
    sigBytes = crypto.sign('sha256', Buffer.from(signingInput, 'utf8'), {
      key: privateKey,
      dsaEncoding: 'ieee-p1363',
    });
  } else if (alg === 'HS256') {
    sigBytes = crypto.createHmac('sha256', privateKey).update(signingInput).digest();
  } else {
    throw new Error(`Unsupported JWT signing alg: ${alg}`);
  }

  return `${signingInput}.${sigBytes.toString('base64url')}`;
}
