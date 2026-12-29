import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {
  generateKeyPair,
  mintGrant,
  attenuateGrant,
  ReceiptLedger,
  verifyLedgerChain,
  exportOcsf,
  PolicyGate,
} from '../../packages/core/index.mjs';

const brokerKey = generateKeyPair('broker_acme');
const orchKey = generateKeyPair('agent_orchestrator');
const gateKey = generateKeyPair('mcp_gate_finance');

const trustedKeys = {
  [brokerKey.kid]: brokerKey.publicKey,
  [orchKey.kid]: orchKey.publicKey,
};
const trustedGateKeys = {
  [gateKey.kid]: gateKey.publicKey,
};

const ledgerPath = path.join(os.tmpdir(), 'agent-grant-demo-receipts.jsonl');
fs.rmSync(ledgerPath, { force: true });
const ledger = new ReceiptLedger({ filePath: ledgerPath, gateKeyPair: gateKey });
const gate = new PolicyGate({ aud: 'mcp://finance-db', trustedKeys, ledger });

console.log('1) Broker mints root grant for user:alice@acme.io -> agent:orchestrator');
const rootGrant = mintGrant({
  sub: 'user:alice@acme.io',
  actor: { id: 'agent:orchestrator', role: 'planner' },
  aud: 'mcp://finance-db',
  allow: ['db.query:*'],
  deny: ['db.query:drop', 'db.export:*'],
  constraints: { max_rows: 500, allowed_tables: ['invoices_2026', 'vendors'] },
  ttlSeconds: 600,
  issuerKeyPair: brokerKey,
});

console.log('2) Orchestrator attenuates to read-only worker (invoices_2026, max 50 rows)');
const workerGrant = attenuateGrant({
  parentGrant: rootGrant,
  delegateActor: { id: 'agent:sql-worker', role: 'reader' },
  allow: ['db.query:select'],
  constraints: { max_rows: 50, allowed_tables: ['invoices_2026'] },
  issuerKeyPair: orchKey,
});

const r1 = await gate.execute({
  grantChain: [rootGrant, workerGrant],
  action: 'db.query:select',
  params: { table: 'invoices_2026', limit: 10 },
  handler: async () => ({ rows: [{ invoice_id: 'INV-101', amount_usd: 1200 }] }),
});
console.log(`   -> SELECT invoices_2026 (limit 10): allowed=${r1.allowed} receipt=${r1.receipt.receipt_id}`);

const r2 = await gate.execute({
  grantChain: [rootGrant, workerGrant],
  action: 'db.query:drop',
  params: { table: 'invoices_2026' },
  handler: async () => ({ dropped: true }),
});
console.log(`   -> DROP invoices_2026: allowed=${r2.allowed} reason="${r2.reason}"`);

const r3 = await gate.execute({
  grantChain: [rootGrant, workerGrant],
  action: 'db.query:select',
  params: { table: 'vendors', limit: 5 },
  handler: async () => ({ rows: [] }),
});
console.log(`   -> SELECT vendors (out of scope): allowed=${r3.allowed} reason="${r3.reason}"`);

const all = ledger.readAll();
const check = verifyLedgerChain(all, trustedGateKeys);
if (!check.valid) {
  console.error(`3) Offline ledger verify failed: ${check.error}`);
  process.exit(1);
}
console.log(`3) Offline ledger verify: valid=${check.valid} count=${check.count} head=${check.head_hash.slice(0, 22)}...`);

const ocsfSample = exportOcsf(all)[0];
console.log(`4) OCSF export class=${ocsfSample.class_name} (${ocsfSample.class_uid}) status=${ocsfSample.status}`);
