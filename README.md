<p align="center">
  <img src="https://raw.githubusercontent.com/PrajyotKore/agent-grant/main/assets/logo.png" alt="agent-grant logo" width="128" />
</p>

<h1 align="center">agent-grant (<code>v1.0.0</code>)</h1>

<p align="center">
  Zero-dependency <strong>delegated capability grants</strong>, <strong>drop-in MCP/A2A policy gates</strong>, <strong>stateless OIDC grant broker + revocation</strong>, and <strong>Ed25519 hash-chained action receipts</strong> for AI agents.
</p>


## Architecture

<p align="center">
  <img src="assets/architecture.png" alt="agent-grant capability delegation and signed audit trail architecture" width="100%" />
</p>

## Why This Exists

Protocols like MCP and A2A standardize *capability* (how agents discover and invoke tools), not *restraint* (who authorized an action across multi-hop agent chains, how to narrow permissions per hop, how to pause for human approval, how to revoke mid-run, and how to prove afterward what actually executed).

`agent-grant` fills that layer with standard cryptography (`Ed25519` + `SHA-256`):

- **Monotonic delegated grants:** Child agents can only *narrow* `allow` scopes, keep inherited `deny` and `require_approval` rules, tighten parameter `constraints` (`max_rows`, `allowed_tables`, `max_spend_usd`, `allowed_repos`), and keep the same or earlier `exp`.
- **Drop-in MCP & A2A gates (`packages/mcp-gate`, `packages/a2a`):** Intercept `stdio` and Streamable HTTP MCP `tools/call` traffic or A2A `tasks/send` envelopes, enforce `PolicyGate` checks, strip sensitive tokens before forwarding upstream, and block unauthorized calls before execution.
- **Stateless OIDC grant broker & CRL (`packages/broker`):** Exchange verified OIDC/JWTs for short-lived root grants, publish active/rotated public keys via `/.well-known/agent-grant-keys.json`, and revoke active worker chains mid-run via signed CRLs (`GET /revocations`).
- **Human approval pause & tamper-evident ledger (`packages/ledger`):** Pause high-risk writes on `require_approval` until a signed webhook approval arrives, persist receipts in JSONL or SQLite (`node:sqlite`), anchor Merkle root checkpoints, and export OCSF (`class_uid: 6003`) events for SIEMs.

## Installation

### Node.js (`>= 18.0.0`, zero runtime dependencies)

```bash
npm install agent-grant
```

```js
import {
  generateKeyPair,
  mintGrant,
  attenuateGrant,
  PolicyGate,
  ReceiptLedger,
  verifyLedgerChain,
} from 'agent-grant';

const brokerKey = generateKeyPair('broker_1');
const orchKey = generateKeyPair('orch_1');
const gateKey = generateKeyPair('gate_1');

const root = mintGrant({
  sub: 'user:alice@acme.io',
  actor: { id: 'agent:orchestrator', role: 'planner' },
  aud: 'mcp://finance-db',
  allow: ['db.query:*'],
  deny: ['db.query:drop'],
  constraints: { max_rows: 500, allowed_tables: ['invoices_2026', 'vendors'] },
  issuerKeyPair: brokerKey,
});

const worker = attenuateGrant({
  parentGrant: root,
  delegateActor: { id: 'agent:sql-worker', role: 'reader' },
  allow: ['db.query:select'],
  constraints: { max_rows: 50, allowed_tables: ['invoices_2026'] },
  issuerKeyPair: orchKey,
});

const ledger = new ReceiptLedger({ gateKeyPair: gateKey });
const gate = new PolicyGate({
  aud: 'mcp://finance-db',
  trustedKeys: { [brokerKey.kid]: brokerKey.publicKey, [orchKey.kid]: orchKey.publicKey },
  ledger,
});

const allowed = await gate.execute({
  grantChain: [root, worker],
  action: 'db.query:select',
  params: { table: 'invoices_2026', limit: 10 },
  handler: async () => ({ rows: [{ invoice_id: 'INV-101' }] }),
});
console.log(allowed.allowed, allowed.receipt.receipt_id);
console.log(verifyLedgerChain(ledger.readAll(), { [gateKey.kid]: gateKey.publicKey }));
```

### Python (`>= 3.10`)

```bash
pip install agent-grant
```

```python
from agent_grant import generate_key_pair, mint, attenuate, require_grant

broker_key = generate_key_pair("broker_py")
orch_key = generate_key_pair("orch_py")
trusted = {broker_key["kid"]: broker_key["publicKey"], orch_key["kid"]: orch_key["publicKey"]}

@require_grant(action="db.query:select", trusted_keys=trusted, aud="mcp://finance-db")
def query_invoices(table: str, limit: int = 10):
    return {"table": table, "limit": limit}
```

## Run Tests & Demos From Source

```bash
git clone https://github.com/PrajyotKore/agent-grant.git
cd agent-grant
npm test
npm run demo
npm run demo:a2a
```

## CLI Usage

```bash
# Generate Ed25519 key pairs
node packages/cli/agent-grant.mjs keygen --kid broker_1 --out broker.json
node packages/cli/agent-grant.mjs keygen --kid agent_orch --out orch.json

# Mint root grant
node packages/cli/agent-grant.mjs mint \
  --key broker.json \
  --sub user:alice@acme.io \
  --actor agent:orchestrator \
  --role planner \
  --aud mcp://finance-db \
  --allow db.query:* \
  --deny db.query:drop \
  --constraints '{"max_rows":500,"allowed_tables":["invoices_2026","vendors"]}' \
  --out root-chain.json

# Delegate narrower grant to worker agent
node packages/cli/agent-grant.mjs delegate \
  --parent root-chain.json \
  --key orch.json \
  --actor agent:sql-worker \
  --role reader \
  --allow db.query:select \
  --constraints '{"max_rows":50,"allowed_tables":["invoices_2026"]}' \
  --out worker-chain.json
```

## Documentation

- [Protect a SQLite or Postgres MCP Server in 5 Minutes](docs/protect-sql-mcp-server.md)
- [Wiring Receipts into SIEMs via OCSF (`class_uid: 6003`)](docs/siem-ocsf-receipts.md)
- [Threat Model](docs/threat-model.md)
- [Release Checklist (`v1.0.0`)](docs/releasing.md)
- [Changelog](CHANGELOG.md)

## Repository Layout

- `spec/` — JSON Schema v0.1 definitions and canonical cross-language test vectors (`spec/vectors/`).
- `packages/core/` — Crypto, strict JSON parser, secret redaction, grant mint/attenuate/verify, approval pause, PolicyGate, and ReceiptLedger.
- `packages/mcp-gate/` — Drop-in `stdio` and Streamable HTTP reverse proxy for MCP servers.
- `packages/broker/` — Persistent key loader, OIDC/JWT verifier, HTTP broker, and signed CRL revocation store.
- `packages/ledger/` — JSONL + optional `node:sqlite` ledger backends and Merkle root checkpoints.
- `packages/a2a/` — A2A `tasks/send` delegation and verification adapter.
- `packages/cli/` — Standalone `agent-grant` CLI.
- `examples/` — Runnable MCP two-hop and A2A delegation demos.
- `sdks/python/` — Native Python Ed25519 SDK + tool decorator + CLI wrapper.

## License

Apache-2.0
