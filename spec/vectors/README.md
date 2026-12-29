# Canonical Test Vectors (`v0.1`)

Fixed JSON test vectors for verifying cross-language compliance (JavaScript, Python, Go, Rust) against the `agent-grant` `v0.1` cryptographic and monotonic attenuation rules.

## Verification Rules

- **Canonical JSON**: Object keys sorted lexicographically at every depth, serialized with no whitespace between tokens (`JSON.stringify` compact form).
- **Grant Signatures**: Ed25519 signature over UTF-8 bytes of the canonical JSON object excluding `sig`, prefixed with `ed25519:` and base64-encoded.
- **Parent Hash Link**: `parent_sig_sha256` equals `sha256:<hex>` of the UTF-8 string `parent.sig`.
- **Receipt Signatures**: Ed25519 signature over UTF-8 bytes of the canonical JSON receipt excluding `gate_sig`.
- **Receipt Hash Chain**: `prev_hash` of receipt `0` is `sha256:` + `0`×64; each subsequent receipt's `prev_hash` is `sha256:<hex>` of the canonical JSON of the previous receipt.
- **Deterministic Time**: Grant chain vectors include an integer UNIX timestamp `now` so expiration checks are deterministic.

## Included Vectors

| File | Scenario | Expected Result |
| --- | --- | --- |
| `valid-two-hop-chain.json` | Root grant attenuated to narrower worker grant | `valid: true` |
| `expired-grant.json` | Valid signatures evaluated at `now >= exp` | `valid: false` (`Grant expired`) |
| `widened-scope.json` | Validly signed child grant widening `allow` to `["*"]` | `valid: false` (`Scope widening`) |
| `valid-ledger.json` | Hash-chained two-receipt ledger (`ALLOW` + `DENY`) | `valid: true`, `count: 2` |
| `tampered-receipt.json` | Receipt `decision` mutated after signing | `valid: false` (`Invalid gate_sig`) |
