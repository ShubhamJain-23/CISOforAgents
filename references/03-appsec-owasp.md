# Phase 3: Web & Application Security (OWASP Top 10:2025 & API Top 10:2023)

Check application code against **OWASP Top 10:2025** and **OWASP API Security Top 10:2023**.

## 1. Broken Access Control & IDOR (A01:2025 / API1:2023, API5:2023)
- **What to look for:** Direct object references (`req.params.id`, `request.args.get("user_id")`) without verifying ownership or tenant membership; missing role checks on admin routes; mass assignment; SSRF (merged into A01/related access controls or checked explicitly).
- **Problem patterns:**
  - Python: `Order.query.get(order_id)` returned without `if order.user_id != current_user.id: abort(403)`.
  - JS/TS: `User.findByIdAndUpdate(req.params.id, req.body)` (IDOR + mass assignment).
- **What good looks like:** Centralized authorization middleware/decorators, object-level ownership checks, explicit field allowlists (DTOs/Pydantic/Zod).
- **Mappings:** OWASP `A01:2025`, CWE-639, CWE-284, MITRE `T1078`, NIST CSF `PR.AA`, ISO 27001 `A.8.3`.

## 2. Security Misconfiguration, Headers & CORS (A02:2025)
- **Problem patterns:**
  - `DEBUG = True` in production, stack traces returned in HTTP 500 responses.
  - `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true`.
  - Missing `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Content-Security-Policy`.
  - Missing CSRF protection on state-changing cookie-authenticated endpoints.
- **What good looks like:** `DEBUG = False`, generic error responses with correlation IDs, strict CORS origin allowlist, full security headers, CSRF tokens or `SameSite=Strict`.
- **Mappings:** OWASP `A02:2025`, CWE-16, NIST CSF `PR.PS`, ISO 27001 `A.8.9`.

## 3. Software Supply Chain Failures (A03:2025)
- Cross-reference Phase 8 (`references/08-supply-chain-secrets.md`): vulnerable/unpinned dependencies, missing lockfiles, compromised CI/CD actions, missing SBOMs.
- **Mappings:** OWASP `A03:2025`, CWE-1395, MITRE `T1195`, NIST CSF `ID.SC`.

## 4. Cryptographic Failures (A04:2025)
- **Problem patterns:**
  - Weak password hashing (`md5`, `sha1`, `sha256` without salt/work factor) instead of `argon2id` / `bcrypt`.
  - Hardcoded encryption keys, ECB mode, HTTP instead of TLS 1.2+.
- **What good looks like:** Argon2id/bcrypt, AES-GCM/ChaCha20-Poly1305, TLS 1.2+, secrets in a secrets manager.
- **Mappings:** OWASP `A04:2025`, CWE-327, CWE-328, NIST CSF `PR.DS`.

## 5. Injection & XSS (A05:2025)
- **Problem patterns:**
  - SQLi (Python): `cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")`
  - SQLi (JS): `db.query("SELECT * FROM users WHERE id = " + req.query.id)`
  - Command Injection: `os.system(f"ping -c 1 {host}")` or `child_process.exec("ls " + dir)`
  - NoSQLi: `db.users.find({ username: req.body.username })` where `req.body.username` can be `{"$ne": null}`.
  - SSTI: `render_template_string(user_input)`
  - XSS (React/JS/Jinja): `dangerouslySetInnerHTML`, `element.innerHTML`, `{{ comment | safe }}`, unescaped HTML formatting.
- **What good looks like:** Parameterized queries / ORM bindings, `subprocess.run([...], shell=False)`, context-aware auto-escaping + DOMPurify + strict CSP.
- **Mappings:** OWASP `A05:2025`, CWE-89, CWE-79, CWE-78, CWE-94, MITRE `T1190`, `T1059`.

## 6. Authentication Failures & Session Flaws (A07:2025)
- **Problem patterns:**
  - JWTs with `alg: none`, weak hardcoded secrets, or missing `exp` validation.
  - Cookies missing `HttpOnly`, `Secure`, `SameSite=Lax|Strict`.
  - Missing brute-force/rate limiting on login/MFA endpoints.
- **Mappings:** OWASP `A07:2025`, CWE-287, CWE-614, MITRE `T1110`.

## 7. Insecure Design, Integrity, Logging & Exception Handling (A06, A08, A09, A10:2025)
- **Insecure Design (A06:2025):** Missing rate limits on expensive/business-critical flows, race conditions on financial/coupon endpoints.
- **Software/Data Integrity (A08:2025):** Insecure deserialization (`pickle.loads(data)`, `yaml.load` without `SafeLoader`, `unserialize()`), unsigned updates.
- **Logging & Alerting Failures (A09:2025):** Missing auth/authz audit logs or logging raw credentials/PII.
- **Mishandling of Exceptional Conditions (A10:2025):** Fail-open `except:` blocks bypassing auth, unhandled exceptions leaking stack traces or DB schemas, resource exhaustion on malformed input.
- **SSRF / Path Traversal / XXE:** URL allowlists + private-IP blocking (`169.254.169.254`), canonical path checks (`os.path.realpath`), `defusedxml`.
