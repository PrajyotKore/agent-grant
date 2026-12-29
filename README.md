# agent-grant (v0.1.0 MVP)

Zero-dependency **delegated capability grants**, **policy gate enforcement**, and **Ed25519 hash-chained action receipts** for MCP and A2A AI agents.

## Why This Exists

Protocols like MCP and A2A standardize *capability* (how agents discover and invoke tools), not *restraint* (who authorized an action across multi-hop agent chains, how to narrow permissions per hop, how to revoke mid-run, and how to prove afterward what actually executed).

`agent-grant` fills that layer with standard cryptography (`Ed25519` + `SHA-256` via Node 18's built-in `node:crypto`):

- **Monotonic delegated grants:** Child agents can only *narrow* `allow` scopes, keep inherited `deny` rules, tighten parameter `constraints` (`max_rows`, `allowed_tables`, `max_spend_usd`, `allowed_repos`), and keep the same or earlier `exp`.
- **PolicyGate middleware:** Verifies the entire grant chain, enforces deny-over-allow rules and parameter constraints, checks revocations, and blocks unauthorized writes before the tool handler runs.
- **Tamper-evident proof ledger:** Every `ALLOW` and `DENY` decision produces an Ed25519-signed receipt linked by `prev_hash` (`sha256:...`) in append-only JSONL, verifiable offline with OCSF export support.

## Quick Start (Zero `npm install` Required)

Requires Node.js >= 18.0.0.

```bash
npm test
npm run demo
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

## Repository Layout

- `spec/` — JSON Schema v0.1 definitions for grants and signed receipts.
- `packages/core/` — Crypto, grant mint/attenuate/verify, PolicyGate, and ReceiptLedger.
- `packages/cli/` — Standalone `agent-grant` CLI.
- `examples/two-hop-mcp-demo/` — End-to-end two-hop delegation and receipt verification demo.
- `sdks/python/` — Thin zero-dependency Python wrapper for verifying grants and ledgers.

## License

Apache-2.0
