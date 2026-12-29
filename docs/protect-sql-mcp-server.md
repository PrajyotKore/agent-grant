# Protect a SQLite or Postgres MCP Server in 5 Minutes

`packages/mcp-gate` wraps any existing `stdio` or Streamable HTTP MCP server with zero changes to the server's code. Every `tools/call` request is checked against the caller's delegated grant chain (`_meta.agent_grant`), sensitive tokens are stripped before forwarding upstream, and every `ALLOW` and `DENY` decision is written to an Ed25519 hash-chained receipt ledger.

## 1. Generate or Load Persistent Keys

```bash
node packages/cli/agent-grant.mjs keygen --kid broker_prod --out broker.json
node packages/cli/agent-grant.mjs keygen --kid gate_sql --out gate.json
```

Extract the public keys into `trusted-keys.json` (`{ "broker_prod": "<SPKI PEM>" }`).

## 2. Configure Tool-to-Scope Mapping

Use [agent-grant.config.json](../agent-grant.config.json) to classify SQL tool calls (`query_sql`, `execute_sql`) into `db.query:select`, `db.query:drop`, `db.query:multi`, etc., and extract `table` and `limit` constraints:

```json
{
  "aud": "mcp://finance-db",
  "tools": {
    "query_sql": {
      "mode": "sql",
      "sqlArg": "sql",
      "actionPrefix": "db.query"
    }
  }
}
```

## 3a. Wrap a Local `stdio` MCP Server

Replace your MCP client's server command with `packages/mcp-gate/stdio.mjs`:

```bash
node packages/mcp-gate/stdio.mjs \
  --config agent-grant.config.json \
  --keys trusted-keys.json \
  --gate-key gate.json \
  --ledger ./receipts.jsonl \
  -- npx -y @modelcontextprotocol/server-postgres "$DATABASE_URL"
```

## 3b. Reverse-Proxy a Remote Streamable HTTP MCP Server

```bash
node packages/mcp-gate/http.mjs \
  --upstream http://127.0.0.1:4000/mcp \
  --port 3000 \
  --config agent-grant.config.json \
  --keys trusted-keys.json \
  --gate-key gate.json \
  --ledger ./receipts.jsonl
```

## 4. Verify What Happened Offline

```bash
node packages/cli/agent-grant.mjs verify-ledger \
  --ledger ./receipts.jsonl \
  --keys trusted-gate-keys.json
```
