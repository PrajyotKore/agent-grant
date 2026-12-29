# Release & Launch Checklist (`v1.0.0`)

## Pre-Release Verification

1. Run the full Node.js test suite (core, canonical vectors, `mcp-gate`, `broker`, `ledger`, `a2a`):
   ```bash
   npm test
   ```
2. Run both runnable demos:
   ```bash
   npm run demo
   npm run demo:a2a
   ```
3. Run Python SDK native vector & decorator tests:
   ```bash
   python -m pip install -e ./sdks/python
   python -m unittest discover -s sdks/python/tests
   ```
4. Verify GitHub Actions CI is green across Ubuntu, macOS, and Windows (Node 18, 20, 22).

## Automated Publishing via GitHub Actions (Recommended)

[release.yml](../.github/workflows/release.yml) runs automatically when you push a `v*` tag (or trigger **Actions -> Release -> Run workflow** manually):

1. **npm (`publish-npm` job)**:
   - **Option A (Granular Access Token)**: Add an `NPM_TOKEN` repository secret under **Settings -> Secrets and variables -> Actions**.
   - **Option B (Trusted Publishing OIDC, no secret needed)**: On `npmjs.com`, add GitHub Actions (`PrajyotKore/agent-grant`, workflow `release.yml`) as a Trusted Publisher for your package.
2. **PyPI (`publish-pypi` job)**:
   - Always builds the `sdks/python` wheel/sdist and saves it as a workflow artifact.
   - Publishes automatically if either `PYPI_API_TOKEN` secret is set or repository variable `PYPI_TRUSTED_PUBLISHING` is set to `true`.

To trigger a release from git:

```bash
git tag -a v1.0.0 -m "agent-grant v1.0.0"
git push origin v1.0.0
```
