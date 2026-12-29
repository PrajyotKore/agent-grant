# Security Policy

## Core Security Invariant

`agent-grant` is built around one strict invariant:

> **No child grant can ever widen authority.**

A delegated child grant—even if validly signed by an authorized delegate key—must be rejected by `verifyGrantChain()` if it widens `allow` scopes, drops inherited `deny` or `require_approval` rules, loosens `constraints`, changes `sub` or `aud`, extends `exp`, or breaks `parent_grant_id` / `parent_sig_sha256` linkage.

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Report vulnerabilities privately using **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab: `https://github.com/PrajyotKore/agent-grant/security/advisories/new`).

Please include:
- A clear description of the vulnerability and affected files/functions
- Steps to reproduce or a minimal proof-of-concept (grant chain, receipt, or payload)
- Potential impact (e.g., signature bypass, attenuation/scope widening, hash-chain collision, or policy gate bypass)

We aim to acknowledge reports within **48 hours** and provide an initial assessment or remediation timeline within **7 days**.

## Threat Model Notes

- **Cryptographic enforcement**: `agent-grant` relies on Ed25519 signatures, SHA-256 hash chaining, and deterministic canonical JSON (`canonicalJson`). Private keys (`broker`, `orchestrator`, `gate`, `approver`) must be protected by the host environment and never committed to source control.
- **Complementary controls**: `agent-grant` enforces delegated capability authorization and tamper-evident audit receipts; it does not replace OS-level sandboxing, network egress controls, or secret management. See [docs/threat-model.md](docs/threat-model.md).
