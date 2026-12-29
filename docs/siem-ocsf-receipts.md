# Wiring Receipts into SIEMs via OCSF (`class_uid: 6003`)

Every action evaluated by `PolicyGate` emits an Ed25519-signed, SHA-256 hash-chained receipt. You can stream or batch-export those receipts into Splunk, Microsoft Sentinel, Datadog, or Amazon Security Lake using the built-in OCSF mapper (`exportOcsf`).

## Export OCSF JSON from CLI

```bash
node packages/cli/agent-grant.mjs verify-ledger \
  --ledger ./receipts.jsonl \
  --keys trusted-gate-keys.json \
  --ocsf ./ocsf-events.json
```

Each emitted event conforms to **OCSF API Activity (`class_uid: 6003`)**:

```json
{
  "class_uid": 6003,
  "class_name": "API Activity",
  "activity_name": "db.query:select",
  "time": "2026-01-01T00:00:00.000Z",
  "status": "Success",
  "message": "Grant verified and constraints satisfied",
  "actor": {
    "user": { "uid": "user:alice@acme.io" },
    "session": { "uid": "gr_..." },
    "agent_chain": ["user:alice@acme.io", "agent:orchestrator", "agent:sql-worker"]
  },
  "record_integrity": {
    "receipt_id": "rc_...",
    "prev_hash": "sha256:...",
    "request_sha256": "sha256:...",
    "response_sha256": "sha256:...",
    "gate_id": "mcp_gate_finance",
    "gate_sig": "ed25519:..."
  }
}
```

## SQLite Storage + Periodic Merkle Checkpoints

For high-volume gates running on Node 22+, store receipts transactionally in `SqliteLedgerBackend` and anchor periodic signed Merkle checkpoints:

```js
import {
  SqliteLedgerBackend,
  ReceiptLedger,
  createMerkleCheckpoint,
} from 'agent-grant/ledger';

const backend = await SqliteLedgerBackend.create({ filePath: './ledger.sqlite' });
const ledger = new ReceiptLedger({ backend, gateKeyPair });

// Export portable JSONL for SIEM ingestion
const jsonl = ledger.exportJsonl();

// Anchor a signed Merkle root checkpoint for external auditors
const checkpoint = createMerkleCheckpoint(ledger.readAll(), gateKeyPair);
```
