# Changelog

All notable changes to `agent-grant` are documented in this file.

## [1.0.0] - 2026-12-29

### Added
- **Core Grants & PolicyGate (`packages/core`)**: Ed25519-signed delegated capability grants (`mintGrant`, `attenuateGrant`, `verifyGrantChain`), monotonic attenuation enforcement, `PolicyGate`, `ReceiptLedger`, OCSF (`class_uid: 6003`) export, and CLI (`packages/cli`).
- **Drop-In MCP Gate (`packages/mcp-gate`)**: Zero-dependency `stdio` wrapper (`stdio.mjs`) and Streamable HTTP reverse proxy (`http.mjs`) with tool-to-scope mapping (`agent-grant.config.json`), `_meta.agent_grant` extraction, and sensitive token/header stripping.
- **Stateless Broker & Revocation (`packages/broker`)**: HTTP broker (`server.mjs`) with `/.well-known/agent-grant-keys.json`, OIDC/JWT exchange (`POST /grants/mint`), cascade revocation (`POST /grants/revoke`), signed CRLs (`GET /revocations`), and persistent key loading (`keys.mjs`).
- **Human Approval & Security Hardening**: `require_approval` scope inheritance with signed webhook pause/callback (`approval.mjs`), `parseJsonStrict` (duplicate JSON key, payload size, and depth checks), `iat` clock-skew bounds, secret redaction (`redactSecrets`), and 200-iteration fuzz tests.
- **Ledger Upgrade (`packages/ledger`)**: Pluggable `JsonlLedgerBackend` and Node 22+ `SqliteLedgerBackend` (`node:sqlite`) plus domain-separated Merkle root checkpoints and inclusion proofs.
- **Native Python SDK & A2A Adapter**: Native Ed25519 Python SDK (`sdks/python/`) with `@require_grant` decorator validated against `spec/vectors/`, plus A2A `tasks/send` delegation helper (`packages/a2a`).
- **Docs & CI**: Canonical cross-language test vectors (`spec/vectors/`), guides in `docs/`, GitHub Actions CI across Linux/Windows/macOS, and automated npm/PyPI release workflow.
