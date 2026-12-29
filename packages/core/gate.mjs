import { redactSecrets, sha256Hex } from './crypto.mjs';
import { scopeMatches, verifyGrantChain } from './grant.mjs';
import { verifyApprovalToken } from './approval.mjs';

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
 * optional human approval gates (require_approval), secret redaction,
 * and unconditionally emits a signed ALLOW or DENY receipt via ReceiptLedger.
 */
export class PolicyGate {
  constructor({
    aud,
    trustedKeys,
    ledger,
    revokedGrantIds = new Set(),
    trustedApproverKeys = {},
    approvalHandler = null,
    maxClockSkewSeconds = 30,
    customCheck = null,
  }) {
    this.aud = aud;
    this.trustedKeys = trustedKeys;
    this.ledger = ledger;
    this.revokedGrantIds = revokedGrantIds;
    this.trustedApproverKeys = trustedApproverKeys;
    this.approvalHandler = approvalHandler;
    this.maxClockSkewSeconds = maxClockSkewSeconds;
    this.customCheck = customCheck;
  }

  revoke(grantId) {
    this.revokedGrantIds.add(grantId);
  }

  async execute({ grantChain, action, params = {}, approvalToken = null, handler }) {
    const verification = verifyGrantChain({
      chain: grantChain,
      trustedKeys: this.trustedKeys,
      expectedAud: this.aud,
      revokedGrantIds: this.revokedGrantIds,
      maxClockSkewSeconds: this.maxClockSkewSeconds,
    });

    const fallbackLeaf = grantChain?.[grantChain.length - 1];
    const actorChain = fallbackLeaf
      ? [fallbackLeaf.sub, ...fallbackLeaf.act.map((a) => a.id)]
      : ['unknown'];
    const redactedRequestPayload = redactSecrets({ action, params });
    const baseMeta = {
      grantId: fallbackLeaf?.grant_id ?? 'unknown',
      sub: fallbackLeaf?.sub ?? 'unknown',
      actorChain,
      action,
      requestPayload: redactedRequestPayload,
    };

    const denyWithReceipt = (reason) => {
      const receipt = this.ledger.append({
        ...baseMeta,
        responsePayload: { error: reason },
        decision: 'DENY',
        reason,
      });
      return { allowed: false, reason, result: null, receipt };
    };

    if (!verification.valid) {
      return denyWithReceipt(verification.error);
    }

    const leaf = verification.leaf;

    // Deny rules take precedence over allow rules
    if (leaf.deny.some((pattern) => scopeMatches(pattern, action))) {
      return denyWithReceipt(`Action denied by explicit deny rule: ${action}`);
    }

    if (!leaf.allow.some((pattern) => scopeMatches(pattern, action))) {
      return denyWithReceipt(`Action not permitted by grant allow scopes: ${action}`);
    }

    const constraintCheck = checkConstraints(leaf.constraints, params);
    if (!constraintCheck.ok) {
      return denyWithReceipt(constraintCheck.reason);
    }

    if (this.customCheck) {
      const customResult = await this.customCheck({ grant: leaf, action, params });
      if (!customResult.ok) {
        return denyWithReceipt(customResult.reason);
      }
    }

    // Check require_approval rules
    let approverId = null;
    const requiresApproval =
      Array.isArray(leaf.require_approval) &&
      leaf.require_approval.some((pattern) => scopeMatches(pattern, action));

    if (requiresApproval) {
      const requestSha256 = sha256Hex(redactedRequestPayload);
      let candidateToken = approvalToken;
      let expectedRequestId = null;

      if (!candidateToken) {
        if (!this.approvalHandler) {
          return denyWithReceipt(`Action requires human approval (${action}) but no approval handler is configured`);
        }
        const approvalResp = await this.approvalHandler({
          grant: leaf,
          actorChain,
          action,
          params: redactSecrets(params),
          requestSha256,
        });
        if (!approvalResp || approvalResp.error) {
          return denyWithReceipt(approvalResp?.error || 'Human approval rejected');
        }
        candidateToken = approvalResp.token ?? approvalResp;
        expectedRequestId = approvalResp.requestId ?? candidateToken?.request_id ?? null;
      }

      const approvalCheck = verifyApprovalToken(candidateToken, {
        expectedRequestId,
        expectedGrantId: leaf.grant_id,
        expectedAction: action,
        expectedRequestSha256: requestSha256,
        trustedApproverKeys: this.trustedApproverKeys,
      });

      if (!approvalCheck.valid) {
        return denyWithReceipt(`Human approval failed: ${approvalCheck.reason}`);
      }
      approverId = approvalCheck.approverId;
    }

    const result = await handler(params);
    const receipt = this.ledger.append({
      ...baseMeta,
      responsePayload: redactSecrets(result),
      decision: 'ALLOW',
      reason: approverId
        ? `Grant verified, constraints satisfied, and approved by ${approverId}`
        : 'Grant verified and constraints satisfied',
      approverId,
    });
    return { allowed: true, reason: 'ALLOW', result, receipt, approver_id: approverId };
  }
}
