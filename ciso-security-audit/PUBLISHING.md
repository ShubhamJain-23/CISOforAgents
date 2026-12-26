# Publishing `ciso-security-audit` to PyPI (`pip`) & npm

Run all commands from inside the `ciso-security-audit/` directory.

---

## 1. Pre-Publish Checks

```bash
# Verify single-source-of-truth SemVer across VERSION, SKILL.md, package.json, evals.json, CHANGELOG.md
python3 scripts/bump_version.py --check

# Run full automated eval & verification test suite
python3 evals/run_evals.py
```

---

## 2. Publish to PyPI (`pip install ciso-security-audit`)

1. Install build tools:
   ```bash
   python3 -m pip install --upgrade build twine
   ```
2. Build source distribution and wheel:
   ```bash
   rm -rf dist/
   python3 -m build
   python3 -m twine check dist/*
   ```
3. *(Recommended)* Test on TestPyPI first:
   ```bash
   python3 -m twine upload --repository testpypi dist/*
   ```
4. Upload to PyPI (using `__token__` + your PyPI API token):
   ```bash
   python3 -m twine upload dist/*
   ```

> **If the name `ciso-security-audit` is already taken on PyPI**, change `name = "ciso-security-audit"` in `pyproject.toml` (e.g., to `cisoforagents` or `ciso-security-audit-shubham`). The installed CLI command remains `ciso-security-audit`.

---

## 3. Publish to npm (`npm install -g ciso-security-audit` / `npx ciso-security-audit`)

1. Verify tarball contents before publishing:
   ```bash
   npm pack --dry-run
   ```
2. Log in to npm:
   ```bash
   npm login
   ```
3. Publish publicly:
   ```bash
   npm publish --access public
   ```

> **If the unscoped name `ciso-security-audit` is already taken on npm**, change `"name"` in `package.json` to a scoped name such as `"@shubhamjain-23/ciso-security-audit"` and publish with `npm publish --access public`.
