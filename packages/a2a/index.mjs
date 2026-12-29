import {
  attenuateGrant,
  checkConstraints,
  scopeMatches,
  verifyGrantChain,
} from '../core/index.mjs';

/**
 * Extract an agent-grant chain from an A2A JSON-RPC tasks/send envelope or Task object.
 */
export function extractA2AGrantChain(taskOrEnvelope, metadataKey = 'agent_grant') {
  const candidate =
    taskOrEnvelope?.params?.metadata?.[metadataKey] ??
    taskOrEnvelope?.metadata?.[metadataKey] ??
    taskOrEnvelope?.params?.message?.metadata?.[metadataKey];

  if (Array.isArray(candidate)) return candidate;
  if (candidate && Array.isArray(candidate.chain)) return candidate.chain;
  return [];
}

/**
 * Attenuate a grant chain and attach it inside an A2A task request envelope
 * when Agent A delegates work to Agent B.
 */
export function delegateA2ATask({
  taskRequest,
  parentGrant,
  delegateActor,
  allow,
  deny = [],
  requireApproval = [],
  constraints,
  exp,
  issuerKeyPair,
  now,
  metadataKey = 'agent_grant',
}) {
  if (!taskRequest || typeof taskRequest !== 'object') {
    throw new Error('delegateA2ATask requires a taskRequest object');
  }
  const parentChain = Array.isArray(parentGrant) ? parentGrant : [parentGrant];
  if (parentChain.length === 0 || !parentChain[parentChain.length - 1]) {
    throw new Error('delegateA2ATask requires a non-empty parentGrant or chain');
  }

  const leafParent = parentChain[parentChain.length - 1];
  const childGrant = attenuateGrant({
    parentGrant: leafParent,
    delegateActor,
    allow,
    deny,
    requireApproval,
    constraints,
    exp,
    now,
    issuerKeyPair,
  });

  const nextChain = [...parentChain, childGrant];
  const cloned = structuredClone(taskRequest);

  if (cloned.params && typeof cloned.params === 'object') {
    cloned.params.metadata = {
      ...(cloned.params.metadata || {}),
      [metadataKey]: nextChain,
    };
  } else {
    cloned.metadata = {
      ...(cloned.metadata || {}),
      [metadataKey]: nextChain,
    };
  }

  return { envelope: cloned, chain: nextChain, childGrant };
}

/**
 * Verify an incoming A2A task request's delegated grant chain and optional action/constraints.
 * If `policyGate` is provided, executes `handler` through PolicyGate to emit signed receipts.
 */
export async function verifyA2ATask({
  taskOrEnvelope,
  trustedKeys,
  expectedAud,
  action,
  params = {},
  policyGate = null,
  handler = async () => ({ ok: true }),
  revokedGrantIds = new Set(),
  now,
  metadataKey = 'agent_grant',
}) {
  const grantChain = extractA2AGrantChain(taskOrEnvelope, metadataKey);

  if (policyGate) {
    return policyGate.execute({
      grantChain,
      action,
      params,
      handler,
    });
  }

  const verification = verifyGrantChain({
    chain: grantChain,
    trustedKeys,
    expectedAud,
    revokedGrantIds,
    now,
  });
  if (!verification.valid) {
    return { valid: false, error: verification.error, chain: grantChain };
  }

  if (action) {
    const leaf = verification.leaf;
    if (leaf.deny.some((p) => scopeMatches(p, action))) {
      return { valid: false, error: `Action denied by explicit deny rule: ${action}`, chain: grantChain };
    }
    if (!leaf.allow.some((p) => scopeMatches(p, action))) {
      return { valid: false, error: `Action not permitted by grant allow scopes: ${action}`, chain: grantChain };
    }
    const constraintRes = checkConstraints(leaf.constraints, params);
    if (!constraintRes.ok) {
      return { valid: false, error: constraintRes.reason, chain: grantChain };
    }
  }

  return { valid: true, leaf: verification.leaf, chain: grantChain };
}
