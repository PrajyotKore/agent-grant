import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateKeyPair,
  mintGrant,
  PolicyGate,
  ReceiptLedger,
  verifyLedgerChain,
} from '../../core/index.mjs';
import {
  delegateA2ATask,
  extractA2AGrantChain,
  verifyA2ATask,
} from '../index.mjs';

test('A2A delegation adapter attaches attenuated chain to tasks/send and enforces scopes with PolicyGate', async () => {
  const brokerKey = generateKeyPair('broker_a2a');
  const agentAKey = generateKeyPair('agent_a');
  const gateKey = generateKeyPair('gate_a2a');

  const trustedKeys = {
    [brokerKey.kid]: brokerKey.publicKey,
    [agentAKey.kid]: agentAKey.publicKey,
  };

  const rootGrant = mintGrant({
    sub: 'user:alice@acme.io',
    actor: { id: 'agent:planner-a', role: 'planner' },
    aud: 'a2a://worker-b',
    allow: ['repo.issue:*', 'repo.pr:read'],
    deny: ['repo.issue:delete'],
    constraints: { allowed_repos: ['acme/app', 'acme/docs'] },
    issuerKeyPair: brokerKey,
  });

  const a2aRequest = {
    jsonrpc: '2.0',
    id: 'task-101',
    method: 'tasks/send',
    params: {
      id: 'task-101',
      message: {
        role: 'user',
        parts: [{ type: 'text', text: 'Summarize open issues in acme/app' }],
      },
    },
  };

  const { envelope, chain } = delegateA2ATask({
    taskRequest: a2aRequest,
    parentGrant: rootGrant,
    delegateActor: { id: 'agent:worker-b', role: 'issue-reader' },
    allow: ['repo.issue:read'],
    constraints: { allowed_repos: ['acme/app'] },
    issuerKeyPair: agentAKey,
  });

  // Original request is not mutated
  assert.equal(a2aRequest.params.metadata, undefined);
  assert.equal(extractA2AGrantChain(envelope).length, 2);
  assert.equal(chain[1].act.length, 2);

  // Stateless verification without PolicyGate
  const okCheck = await verifyA2ATask({
    taskOrEnvelope: envelope,
    trustedKeys,
    expectedAud: 'a2a://worker-b',
    action: 'repo.issue:read',
    params: { repo: 'acme/app' },
  });
  assert.equal(okCheck.valid, true);

  // PolicyGate enforcement + signed receipt emission
  const ledger = new ReceiptLedger({ gateKeyPair: gateKey });
  const gate = new PolicyGate({
    aud: 'a2a://worker-b',
    trustedKeys,
    ledger,
  });

  const allowDecision = await verifyA2ATask({
    taskOrEnvelope: envelope,
    policyGate: gate,
    action: 'repo.issue:read',
    params: { repo: 'acme/app' },
    handler: async () => ({ issues: ['#12'] }),
  });
  assert.equal(allowDecision.allowed, true);
  assert.equal(allowDecision.receipt.decision, 'ALLOW');

  // Agent B attempting out-of-scope repo or delete is blocked with DENY receipt
  const denyDecision = await verifyA2ATask({
    taskOrEnvelope: envelope,
    policyGate: gate,
    action: 'repo.issue:delete',
    params: { repo: 'acme/app' },
    handler: async () => ({ deleted: true }),
  });
  assert.equal(denyDecision.allowed, false);
  assert.equal(denyDecision.receipt.decision, 'DENY');

  const receipts = ledger.readAll();
  assert.equal(receipts.length, 2);
  assert.equal(
    verifyLedgerChain(receipts, { [gateKey.kid]: gateKey.publicKey }).valid,
    true
  );
});
