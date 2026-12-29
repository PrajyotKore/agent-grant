# Release & Launch Checklist (`v1.0.0`)

## Pre-Release Verification

1. Run the full Node.js test suite (core, canonical vectors, `mcp-gate`, `broker`, `ledger`, `a2a`):
   ```bash
   npm test
   ```
2. Run both runnable demos:
   ```bash
   npm run demo
   node examples/a2a-delegation-demo/demo.mjs
   ```
3. Run Python SDK native vector & decorator tests:
   ```bash
   python -m pip install -e ./sdks/python
   python -m unittest discover -s sdks/python/tests
   ```
4. Verify GitHub Actions CI is green across Ubuntu, macOS, and Windows (Node 18, 20, 22).

## Publishing Packages

1. **Tag the release**:
   ```bash
   git tag -a v1.0.0 -m "agent-grant v1.0.0"
   git push origin v1.0.0
   ```
2. **Publish to npm**:
   ```bash
   npm publish --access public
   ```
3. **Publish Python SDK to PyPI**:
   ```bash
   python -m build sdks/python
   python -m twine upload sdks/python/dist/*
   ```
