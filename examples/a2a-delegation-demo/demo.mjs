import {
  generateKeyPair,
  mintGrant,
  PolicyGate,
  ReceiptLedger,
  verifyLedgerChain,
} from '../../packages/core/index.mjs';
import { delegateA2ATask, verifyA2ATask } from '../../packages/a2a/index.mjs';

const brokerKey = generateKeyPair('broker_acme');
const agentAKey = generateKeyPair('agent_a');
const gateKey = generateKeyPair('a2a_gate_b');

const trustedKeys = {
  [brokerKey.kid]: brokerKey.publicKey,
  [agentAKey.kid]: agentAKey.publicKey,
};

const rootGrant = mintGrant({
  sub: 'user:alice@acme.io',
  actor: { id: 'agent:planner-a', role: 'planner' },
  aud: 'a2a://billing-agent-b',
  allow: ['billing.invoice:*'],
  deny: ['billing.invoice:refund'],
  constraints: { max_spend_usd: 500 },
  issuerKeyPair: brokerKey,
});

const { envelope } = delegateA2ATask({
  taskRequest: {
    jsonrpc: '2.0',
    id: 'a2a-task-1',
    method: 'tasks/send',
    params: {
      id: 'a2a-task-1',
      message: { role: 'user', parts: [{ type: 'text', text: 'Read invoice #101' }] },
    },
  },
  parentGrant: rootGrant,
  delegateActor: { id: 'agent:billing-worker-b', role: 'reader' },
  allow: ['billing.invoice:read'],
  constraints: { max_spend_usd: 0 },
  issuerKeyPair: agentAKey,
});

const ledger = new ReceiptLedger({ gateKeyPair: gateKey });
const gate = new PolicyGate({ aud: 'a2a://billing-agent-b', trustedKeys, ledger });

const allowRes = await verifyA2ATask({
  taskOrEnvelope: envelope,
  policyGate: gate,
  action: 'billing.invoice:read',
  handler: async () => ({ invoice: 'INV-101', total_usd: 1200 }),
});
console.log(`A2A allow: allowed=${allowRes.allowed} receipt=${allowRes.receipt.receipt_id}`);

const denyRes = await verifyA2ATask({
  taskOrEnvelope: envelope,
  policyGate: gate,
  action: 'billing.invoice:refund',
  params: { amount_usd: 100 },
  handler: async () => ({ refunded: true }),
});
console.log(`A2A deny: allowed=${denyRes.allowed} reason="${denyRes.reason}"`);
console.log(`Ledger valid: ${verifyLedgerChain(ledger.readAll(), { [gateKey.kid]: gateKey.publicKey }).valid}`);
