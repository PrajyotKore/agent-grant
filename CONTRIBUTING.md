# Contributing to `agent-grant`

Thank you for contributing to `agent-grant`!

## Core Security Invariant

Every change to grant minting, attenuation, verification, or policy enforcement must preserve the core invariant:

> **No child grant can ever widen authority.**

Specifically, across any delegation hop (`parent -> child`):
- `allow` scopes in the child must be a strict subset of the parent's `allow` scopes.
- Every `deny` rule in the parent must remain enforced in the child.
- Numeric constraints (`max_rows`, `max_spend_usd`) may only decrease or stay equal; allowlist constraints (`allowed_tables`, `allowed_repos`) may only shrink or stay equal.
- `sub` and `aud` must match the parent grant.
- `exp` must not exceed the parent's `exp`.
- Both `attenuateGrant()` (creation time) and `verifyGrantChain()` (verification time) must enforce these rules independently.

## Design Principles

- **Zero runtime dependencies in core**: `packages/core` and `packages/cli` rely solely on Node.js built-in modules (`node:crypto`, `node:fs`, `node:path`, `node:test`, etc.) and support Node.js >= 18.0.0.
- **Cross-language compatibility**: Any change to canonical JSON serialization, hashing, signatures, or schema fields must stay aligned with `spec/` and `spec/vectors/`.

## Local Development & Checks

Run the full test suite (including canonical vector checks) and the two-hop demo before opening a pull request:

```bash
npm test
npm run demo
python -m py_compile sdks/python/agent_grant/__init__.py sdks/python/agent_grant/client.py
```

(On Windows PowerShell without `RemoteSigned` enabled, you can use `npm.cmd test` and `npm.cmd run demo`.)

## Pull Request Guidelines

1. Keep changes focused and add unit tests in `packages/core/test/` for any new behavior or bug fix.
2. If you add or modify verification or cryptographic rules, include or update fixtures in `spec/vectors/`.
3. Preserve existing Apache-2.0 licensing (`LICENSE`).
