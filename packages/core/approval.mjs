import http from 'node:http';
import {
  canonicalJson,
  parseJsonStrict,
  randomId,
  signObject,
  signWebhookHmac,
  verifyObject,
} from './crypto.mjs';

/**
 * Mint an Ed25519-signed human approval token bound to a specific grant, action, and request hash.
 */
export function mintApprovalToken({
  requestId,
  grantId,
  action,
  requestSha256,
  approverId,
  approved = true,
  ttlSeconds = 300,
  now = Math.floor(Date.now() / 1000),
  approverKeyPair,
}) {
  if (!grantId || !action || !requestSha256 || !approverId || !approverKeyPair?.privateKey) {
    throw new Error('mintApprovalToken requires grantId, action, requestSha256, approverId, and approverKeyPair');
  }
  const token = {
    version: '0.1',
    approval_id: randomId('apv'),
    ...(requestId ? { request_id: requestId } : {}),
    grant_id: grantId,
    action,
    request_sha256: requestSha256,
    approver_id: approverId,
    approved: Boolean(approved),
    iat: now,
    exp: now + ttlSeconds,
    issuer: approverKeyPair.kid,
  };
  token.sig = signObject(token, approverKeyPair.privateKey, 'sig');
  return token;
}

/**
 * Verify a signed human approval token and confirm binding to grant, action, and request_sha256.
 */
export function verifyApprovalToken(
  token,
  {
    expectedRequestId = null,
    expectedGrantId,
    expectedAction,
    expectedRequestSha256,
    trustedApproverKeys = {},
    now = Math.floor(Date.now() / 1000),
  }
) {
  if (!token || typeof token !== 'object') {
    return { valid: false, reason: 'Missing human approval token' };
  }
  const pubKey = trustedApproverKeys[token.issuer];
  if (!pubKey) {
    return { valid: false, reason: `Unknown approver key: ${token.issuer}` };
  }
  if (!verifyObject(token, pubKey, 'sig')) {
    return { valid: false, reason: 'Invalid approval token signature' };
  }
  if (typeof token.exp !== 'number' || token.exp <= now) {
    return { valid: false, reason: 'Approval token expired' };
  }
  if (!token.approved) {
    return { valid: false, reason: `Action explicitly rejected by ${token.approver_id || 'approver'}` };
  }
  if (expectedRequestId && token.request_id && token.request_id !== expectedRequestId) {
    return { valid: false, reason: 'Approval token request_id mismatch' };
  }
  if (token.grant_id !== expectedGrantId) {
    return { valid: false, reason: 'Approval token grant_id mismatch' };
  }
  if (token.action !== expectedAction) {
    return { valid: false, reason: 'Approval token action mismatch' };
  }
  if (token.request_sha256 !== expectedRequestSha256) {
    return { valid: false, reason: 'Approval token request_sha256 mismatch' };
  }
  if (!token.approver_id || typeof token.approver_id !== 'string') {
    return { valid: false, reason: 'Approval token missing approver_id' };
  }
  return { valid: true, approverId: token.approver_id, token };
}

/**
 * Create a signed-webhook approval pause handler for PolicyGate.
 * Fires a signed HTTP webhook and awaits a POST callback carrying the signed approval token.
 */
export function createWebhookApprovalHandler({
  webhookUrl,
  webhookSecret,
  gateKeyPair = null,
  timeoutMs = 30000,
  callbackHost = '127.0.0.1',
  callbackPort = 0,
  fetchImpl = fetch,
}) {
  if (!webhookUrl) {
    throw new Error('createWebhookApprovalHandler requires webhookUrl');
  }

  return async function requestWebhookApproval({
    grant,
    actorChain,
    action,
    params,
    requestSha256,
  }) {
    const requestId = randomId('apreq');
    let settled = false;
    let timer = null;

    let resolveWaiter;
    const waitPromise = new Promise((resolve) => {
      resolveWaiter = resolve;
    });

    const callbackServer = http.createServer((req, res) => {
      const reqUrl = new URL(req.url || '/', 'http://localhost');
      if (req.method !== 'POST' || reqUrl.pathname !== `/approve/${requestId}`) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Not found' }));
        return;
      }

      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        try {
          const body = parseJsonStrict(Buffer.concat(chunks).toString('utf8'));
          const token = body.token ?? body;
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ received: true, request_id: requestId }));
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            resolveWaiter({ token });
          }
        } catch (err) {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: err.message }));
        }
      });
    });

    await new Promise((resolve) => callbackServer.listen(callbackPort, callbackHost, resolve));
    const port = callbackServer.address().port;
    const callbackUrl = `http://${callbackHost}:${port}/approve/${requestId}`;

    try {
      timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          resolveWaiter({ error: 'Human approval timed out' });
        }
      }, timeoutMs);

      const webhookPayload = {
        version: '0.1',
        event: 'agent_grant.approval_required',
        request_id: requestId,
        callback_url: callbackUrl,
        grant_id: grant.grant_id,
        sub: grant.sub,
        actor_chain: actorChain,
        action,
        params,
        request_sha256: requestSha256,
        ts: new Date().toISOString(),
      };

      const bodyString = canonicalJson(webhookPayload);
      const headers = {
        'content-type': 'application/json',
      };
      if (webhookSecret) {
        headers['x-agent-grant-signature'] = signWebhookHmac(bodyString, webhookSecret);
      }
      if (gateKeyPair?.privateKey) {
        headers['x-agent-grant-gate-sig'] = signObject(
          webhookPayload,
          gateKeyPair.privateKey,
          'sig'
        );
      }

      const webhookRes = await fetchImpl(webhookUrl, {
        method: 'POST',
        headers,
        body: bodyString,
      });
      if (!webhookRes.ok) {
        clearTimeout(timer);
        return { error: `Approval webhook failed with HTTP ${webhookRes.status}` };
      }

      // If webhook responded directly with an inline approval token, accept it immediately
      const contentType = webhookRes.headers?.get?.('content-type') ?? '';
      if (contentType.includes('application/json')) {
        try {
          const inlineBody = await webhookRes.json();
          if (inlineBody && (inlineBody.sig || inlineBody.token?.sig)) {
            clearTimeout(timer);
            settled = true;
            return { token: inlineBody.token ?? inlineBody };
          }
        } catch {
          // Wait for callback POST
        }
      }

      return await waitPromise;
    } finally {
      clearTimeout(timer);
      callbackServer.closeAllConnections?.();
      callbackServer.close();
    }
  };
}
