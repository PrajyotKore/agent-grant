# Threat Model

`agent-grant` provides a cryptographic capability-delegation and auditability layer between AI agents and the tools/APIs they invoke. It complements—rather than replaces—infrastructure isolation.

## What `agent-grant` Prevents

| Threat | Mechanism |
| --- | --- |
| **Privilege escalation / scope widening** | `attenuateGrant()` and `verifyGrantChain()` enforce monotonic narrowing across `allow`, `deny`, `require_approval`, `constraints`, `sub`, `aud`, and `exp`. |
| **Confused deputy across multi-hop agents** | Every hop appends to `act[]` and links `parent_grant_id` + `parent_sig_sha256`, binding downstream workers to the originating principal (`sub`) and target (`aud`). |
| **Unauthorized high-risk mutations** | `require_approval` pauses `PolicyGate` until a signed human approval token bound to `(grant_id, action, request_sha256)` is verified. |
| **Post-hoc log tampering or silent drops** | `ReceiptLedger` emits Ed25519-signed receipts linked by `prev_hash` (`sha256:...`), verifiable offline and anchorable via Merkle checkpoints. |
| **Duplicate-key / parser-differential bypasses** | `parseJsonStrict()` rejects duplicate JSON object keys, oversized payloads, and excessive nesting before canonicalization (`canonicalJson()`). |
| **Stale / compromised agent sessions** | Short-lived root grants (`5–15 min`) plus signed CRLs (`GET /revocations`) and parent-grant cascade revocation stop active workers mid-run. |
| **Credential leakage into logs or upstream tools** | `mcp-gate` strips `_meta.agent_grant` and sensitive token fields before forwarding upstream; `redactSecrets()` hashes raw secret values before logging `request_sha256`. |

## What Still Requires OS Sandboxing & Infrastructure Controls

- **Untrusted code execution inside a tool**: If a permitted tool executes arbitrary shell commands or SQLite extensions, OS sandboxing (containers, gVisor, seccomp, read-only mounts) is required to contain process behavior.
- **Direct network bypasses around `mcp-gate`**: If an agent has direct network access to the upstream DB/API without passing through `mcp-gate`, network policies / mTLS / firewall rules must enforce that only the gate can reach the backend.
- **Key custody**: Private keys (`broker`, `orchestrator`, `gate`, `approver`) must be stored in KMS/HSM/vault secrets and rotated via `/.well-known/agent-grant-keys.json`.
- **Prompt injection defense**: `agent-grant` cannot stop an agent from requesting an action *within* its granted scope if tricked by prompt injection; keep granted scopes minimal and gate destructive actions with `require_approval`.
