import { scopeMatches, verifyGrantChain } from './grant.mjs';

/**
 * Default parameter-level constraint evaluator.
 * Supports max_rows, max_spend_usd, allowed_tables, and allowed_repos.
 */
export function checkConstraints(constraints = {}, params = {}) {
  if (constraints.max_rows !== undefined && params.limit !== undefined) {
    if (params.limit > constraints.max_rows) {
      return { ok: false, reason: `limit=${params.limit} exceeds max_rows=${constraints.max_rows}` };
    }
  }
  if (constraints.max_spend_usd !== undefined && params.amount_usd !== undefined) {
    if (params.amount_usd > constraints.max_spend_usd) {
      return { ok: false, reason: `amount_usd=${params.amount_usd} exceeds max_spend_usd=${constraints.max_spend_usd}` };
    }
  }
  if (Array.isArray(constraints.allowed_tables) && params.table !== undefined) {
    if (!constraints.allowed_tables.includes(params.table)) {
      return { ok: false, reason: `table=${params.table} is not in allowed_tables` };
    }
  }
  if (Array.isArray(constraints.allowed_repos) && params.repo !== undefined) {
    if (!constraints.allowed_repos.includes(params.repo)) {
      return { ok: false, reason: `repo=${params.repo} is not in allowed_repos` };
    }
  }
  return { ok: true, reason: 'Constraints satisfied' };
}

/**
 * PolicyGate enforces delegated grant verification, scope/constraint checks,
 * and unconditionally emits a signed ALLOW or DENY receipt via ReceiptLedger.
 */
export class PolicyGate {
  constructor({ aud, trustedKeys, ledger, revokedGrantIds = new Set(), customCheck = null }) {
    this.aud = aud;
    this.trustedKeys = trustedKeys;
    this.ledger = ledger;
    this.revokedGrantIds = revokedGrantIds;
    this.customCheck = customCheck;
  }

  revoke(grantId) {
    this.revokedGrantIds.add(grantId);
  }

  async execute({ grantChain, action, params = {}, handler }) {
    const verification = verifyGrantChain({
      chain: grantChain,
      trustedKeys: this.trustedKeys,
      expectedAud: this.aud,
      revokedGrantIds: this.revokedGrantIds,
    });

    const fallbackLeaf = grantChain?.[grantChain.length - 1];
    const actorChain = fallbackLeaf
      ? [fallbackLeaf.sub, ...fallbackLeaf.act.map((a) => a.id)]
      : ['unknown'];
    const baseMeta = {
      grantId: fallbackLeaf?.grant_id ?? 'unknown',
      sub: fallbackLeaf?.sub ?? 'unknown',
      actorChain,
      action,
      requestPayload: { action, params },
    };

    if (!verification.valid) {
      const receipt = this.ledger.append({
        ...baseMeta,
        responsePayload: { error: verification.error },
        decision: 'DENY',
        reason: verification.error,
      });
      return { allowed: false, reason: verification.error, result: null, receipt };
    }

    const leaf = verification.leaf;

    // Deny rules take precedence over allow rules
    if (leaf.deny.some((pattern) => scopeMatches(pattern, action))) {
      const reason = `Action denied by explicit deny rule: ${action}`;
      const receipt = this.ledger.append({
        ...baseMeta,
        responsePayload: { error: reason },
        decision: 'DENY',
        reason,
      });
      return { allowed: false, reason, result: null, receipt };
    }

    if (!leaf.allow.some((pattern) => scopeMatches(pattern, action))) {
      const reason = `Action not permitted by grant allow scopes: ${action}`;
      const receipt = this.ledger.append({
        ...baseMeta,
        responsePayload: { error: reason },
        decision: 'DENY',
        reason,
      });
      return { allowed: false, reason, result: null, receipt };
    }

    const constraintCheck = checkConstraints(leaf.constraints, params);
    if (!constraintCheck.ok) {
      const receipt = this.ledger.append({
        ...baseMeta,
        responsePayload: { error: constraintCheck.reason },
        decision: 'DENY',
        reason: constraintCheck.reason,
      });
      return { allowed: false, reason: constraintCheck.reason, result: null, receipt };
    }

    if (this.customCheck) {
      const customResult = await this.customCheck({ grant: leaf, action, params });
      if (!customResult.ok) {
        const receipt = this.ledger.append({
          ...baseMeta,
          responsePayload: { error: customResult.reason },
          decision: 'DENY',
          reason: customResult.reason,
        });
        return { allowed: false, reason: customResult.reason, result: null, receipt };
      }
    }

    const result = await handler(params);
    const receipt = this.ledger.append({
      ...baseMeta,
      responsePayload: result,
      decision: 'ALLOW',
      reason: 'Grant verified and constraints satisfied',
    });
    return { allowed: true, reason: 'ALLOW', result, receipt };
  }
}
