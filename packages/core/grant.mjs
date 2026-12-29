import { randomId, sha256Hex, signObject, verifyObject } from './crypto.mjs';

/**
 * Match a concrete action (e.g. "db.query:select") against a scope pattern
 * (e.g. "db.query:*", "db.*", "*", or exact match).
 */
export function scopeMatches(pattern, action) {
  if (pattern === '*') return true;
  if (pattern === action) return true;
  if (pattern.endsWith('*')) {
    return action.startsWith(pattern.slice(0, -1));
  }
  return false;
}

/**
 * Return true if every pattern in childAllow is covered by at least one pattern
 * in parentAllow (prevents scope widening on delegation).
 */
function isAllowSubset(parentAllow, childAllow) {
  if (!Array.isArray(childAllow) || childAllow.length === 0) return false;
  return childAllow.every((childScope) =>
    parentAllow.some((parentScope) => scopeMatches(parentScope, childScope))
  );
}

/**
 * Return true if every deny rule from parent is still enforced in child
 * (prevents dropping inherited deny rules).
 */
function preservesDenyRules(parentDeny, childDeny) {
  return parentDeny.every((pDeny) =>
    childDeny.some((cDeny) => scopeMatches(cDeny, pDeny))
  );
}

/**
 * Validate numeric and allowlist constraints only tighten from parent -> child.
 */
function areConstraintsAttenuated(parent = {}, child = {}) {
  for (const [key, pVal] of Object.entries(parent)) {
    if (!(key in child)) return false;
    const cVal = child[key];
    if (typeof pVal === 'number') {
      if (typeof cVal !== 'number' || cVal > pVal) return false;
    } else if (Array.isArray(pVal)) {
      if (!Array.isArray(cVal)) return false;
      if (!cVal.every((item) => pVal.includes(item))) return false;
    }
  }
  return true;
}

/**
 * Mint a root delegated grant signed by the broker/issuer key.
 */
export function mintGrant({
  sub,
  actor,
  aud,
  allow,
  deny = [],
  requireApproval = [],
  constraints = {},
  ttlSeconds = 900,
  now = Math.floor(Date.now() / 1000),
  issuerKeyPair,
}) {
  if (!sub || !actor?.id || !actor?.role || !aud || !Array.isArray(allow) || allow.length === 0) {
    throw new Error('mintGrant requires sub, actor{id,role}, aud, and non-empty allow[]');
  }
  const grant = {
    version: '0.1',
    grant_id: randomId('gr'),
    parent_grant_id: null,
    parent_sig_sha256: null,
    sub,
    act: [{ id: actor.id, role: actor.role }],
    aud,
    allow: [...allow],
    deny: [...deny],
    ...(requireApproval.length > 0 ? { require_approval: [...requireApproval] } : {}),
    constraints: structuredClone(constraints),
    iat: now,
    exp: now + ttlSeconds,
    issuer: issuerKeyPair.kid,
  };
  grant.sig = signObject(grant, issuerKeyPair.privateKey, 'sig');
  return grant;
}

/**
 * Attenuate a parent grant for a downstream agent.
 * Enforces monotonic narrowing: child cannot widen scopes, drop denies,
 * drop require_approval rules, loosen constraints, change sub/aud, or extend exp.
 */
export function attenuateGrant({
  parentGrant,
  delegateActor,
  allow,
  deny = [],
  requireApproval = [],
  constraints,
  exp,
  issuerKeyPair,
  now = Math.floor(Date.now() / 1000),
}) {
  if (!delegateActor?.id || !delegateActor?.role) {
    throw new Error('attenuateGrant requires delegateActor{id,role}');
  }
  const nextAllow = allow ?? [...parentGrant.allow];
  const nextDeny = Array.from(new Set([...parentGrant.deny, ...deny]));
  const parentApproval = parentGrant.require_approval ?? [];
  const nextRequireApproval = Array.from(new Set([...parentApproval, ...requireApproval]));
  const nextConstraints = constraints ? structuredClone(constraints) : structuredClone(parentGrant.constraints);
  const nextExp = exp !== undefined ? exp : parentGrant.exp;

  if (!isAllowSubset(parentGrant.allow, nextAllow)) {
    throw new Error('Attenuation rejected: child allow scopes exceed parent grant');
  }
  if (!preservesDenyRules(parentGrant.deny, nextDeny)) {
    throw new Error('Attenuation rejected: child dropped inherited deny rule');
  }
  if (!preservesDenyRules(parentApproval, nextRequireApproval)) {
    throw new Error('Attenuation rejected: child dropped inherited require_approval rule');
  }
  if (!areConstraintsAttenuated(parentGrant.constraints, nextConstraints)) {
    throw new Error('Attenuation rejected: child loosened parent constraints');
  }
  if (nextExp > parentGrant.exp) {
    throw new Error('Attenuation rejected: child exp exceeds parent exp');
  }

  const grant = {
    version: '0.1',
    grant_id: randomId('gr'),
    parent_grant_id: parentGrant.grant_id,
    parent_sig_sha256: sha256Hex(parentGrant.sig),
    sub: parentGrant.sub,
    act: [...parentGrant.act, { id: delegateActor.id, role: delegateActor.role }],
    aud: parentGrant.aud,
    allow: nextAllow,
    deny: nextDeny,
    ...(nextRequireApproval.length > 0 ? { require_approval: nextRequireApproval } : {}),
    constraints: nextConstraints,
    iat: now,
    exp: nextExp,
    issuer: issuerKeyPair.kid,
  };
  grant.sig = signObject(grant, issuerKeyPair.privateKey, 'sig');
  return grant;
}

/**
 * Verify an ordered grant chain from [rootGrant, ..., leafGrant].
 * Checks Ed25519 signatures, parent hash linkage, monotonic attenuation,
 * clock-skew tolerance on iat, expiration, audience match, and revocation set.
 */
export function verifyGrantChain({
  chain,
  trustedKeys,
  expectedAud,
  revokedGrantIds = new Set(),
  now = Math.floor(Date.now() / 1000),
  maxClockSkewSeconds = 30,
}) {
  if (!Array.isArray(chain) || chain.length === 0) {
    return { valid: false, error: 'Grant chain is empty' };
  }
  const revokedSet = revokedGrantIds instanceof Set ? revokedGrantIds : new Set(revokedGrantIds);

  for (let i = 0; i < chain.length; i++) {
    const grant = chain[i];
    const pubKey = trustedKeys[grant.issuer];
    if (!pubKey) {
      return { valid: false, error: `Unknown issuer key: ${grant.issuer}` };
    }
    if (!verifyObject(grant, pubKey, 'sig')) {
      return { valid: false, error: `Invalid signature on grant ${grant.grant_id}` };
    }
    if (revokedSet.has(grant.grant_id) || (grant.parent_grant_id && revokedSet.has(grant.parent_grant_id))) {
      const revokedId = revokedSet.has(grant.grant_id) ? grant.grant_id : grant.parent_grant_id;
      return { valid: false, error: `Grant revoked: ${revokedId}` };
    }
    if (typeof grant.iat !== 'number' || typeof grant.exp !== 'number') {
      return { valid: false, error: `Invalid timestamps on grant ${grant.grant_id}` };
    }
    if (grant.exp < grant.iat) {
      return { valid: false, error: `Grant exp precedes iat: ${grant.grant_id}` };
    }
    if (grant.iat > now + maxClockSkewSeconds) {
      return { valid: false, error: `Grant iat is in the future: ${grant.grant_id}` };
    }
    if (grant.exp <= now) {
      return { valid: false, error: `Grant expired: ${grant.grant_id}` };
    }
    if (expectedAud && grant.aud !== expectedAud) {
      return { valid: false, error: `Audience mismatch on ${grant.grant_id}: got ${grant.aud}` };
    }

    if (i === 0) {
      if (grant.parent_grant_id !== null) {
        return { valid: false, error: 'Root grant must have parent_grant_id = null' };
      }
    } else {
      const parent = chain[i - 1];
      if (grant.parent_grant_id !== parent.grant_id) {
        return { valid: false, error: `Broken parent_grant_id link at ${grant.grant_id}` };
      }
      if (grant.parent_sig_sha256 !== sha256Hex(parent.sig)) {
        return { valid: false, error: `Broken parent_sig_sha256 link at ${grant.grant_id}` };
      }
      if (grant.sub !== parent.sub || grant.aud !== parent.aud) {
        return { valid: false, error: `Principal or audience drift at ${grant.grant_id}` };
      }
      if (!isAllowSubset(parent.allow, grant.allow)) {
        return { valid: false, error: `Scope widening detected at ${grant.grant_id}` };
      }
      if (!preservesDenyRules(parent.deny, grant.deny)) {
        return { valid: false, error: `Deny rule dropped at ${grant.grant_id}` };
      }
      if (!preservesDenyRules(parent.require_approval ?? [], grant.require_approval ?? [])) {
        return { valid: false, error: `Approval rule dropped at ${grant.grant_id}` };
      }
      if (!areConstraintsAttenuated(parent.constraints, grant.constraints)) {
        return { valid: false, error: `Constraint loosening detected at ${grant.grant_id}` };
      }
      if (grant.exp > parent.exp) {
        return { valid: false, error: `Expiry extension detected at ${grant.grant_id}` };
      }
      if (grant.act.length !== parent.act.length + 1) {
        return { valid: false, error: `Invalid actor chain length at ${grant.grant_id}` };
      }
    }
  }

  return { valid: true, leaf: chain[chain.length - 1] };
}
