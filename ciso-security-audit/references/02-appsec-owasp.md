# Phase 3: Web & Application Security (OWASP)

Check application code against OWASP Top 10 and OWASP API Security Top 10.

## 1. Broken Access Control & IDOR (OWASP A01 / API1, API5)
- **What to look for:** Direct object references (`req.params.id`, `request.args.get("user_id")`) without verifying ownership or tenant membership; missing role checks on admin routes; mass assignment.
- **Problem patterns:**
  - Python: `Order.query.get(order_id)` returned without `if order.user_id != current_user.id: abort(403)`.
  - JS/TS: `User.findByIdAndUpdate(req.params.id, req.body)` (IDOR + mass assignment).
- **What good looks like:** Centralized authorization middleware/decorators, object-level ownership checks, explicit field allowlists (DTOs/Pydantic/Zod).
- **Mappings:** CWE-639, CWE-284, MITRE `T1078`, NIST CSF `PR.AA`, ISO 27001 `A.8.3`.

## 2. Injection: SQL, NoSQL, Command, Template (OWASP A03)
- **Problem patterns:**
  - SQLi (Python): `cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")`
  - SQLi (JS): `db.query("SELECT * FROM users WHERE id = " + req.query.id)`
  - Command Injection: `os.system(f"ping -c 1 {host}")` or `child_process.exec("ls " + dir)`
  - NoSQLi: `db.users.find({ username: req.body.username })` where `req.body.username` can be `{"$ne": null}`.
  - SSTI: `render_template_string(user_input)`
- **What good looks like:** Parameterized queries / ORM bindings (`cursor.execute("... WHERE name = %s", (name,))`), `subprocess.run([...], shell=False)`, strict schema validation.
- **Mappings:** CWE-89, CWE-78, CWE-94, MITRE `T1190`, `T1059`.

## 3. Cross-Site Scripting (XSS) (OWASP A03)
- **Problem patterns:**
  - React: `dangerouslySetInnerHTML={{ __html: userContent }}`
  - Vanilla JS: `element.innerHTML = data.comment`
  - Jinja2/Flask: `{{ comment | safe }}` or `Markup(comment)`
- **What good looks like:** Context-aware auto-escaping, DOMPurify sanitization when HTML is required, strict Content-Security-Policy (CSP) without `unsafe-inline`.
- **Mappings:** CWE-79, MITRE `T1059.007`.

## 4. Auth, Session & Cryptographic Failures (OWASP A02, A07)
- **Problem patterns:**
  - Weak password hashing (`md5`, `sha1`, `sha256` without salt/work factor) instead of `argon2` / `bcrypt`.
  - JWTs with `alg: none`, weak hardcoded secrets, or missing `exp` validation.
  - Cookies missing `HttpOnly`, `Secure`, `SameSite=Lax|Strict`.
  - Hardcoded encryption keys or ECB mode.
- **What good looks like:** Argon2id/bcrypt, short-lived JWTs with asymmetric keys or strong rotated secrets, `HttpOnly; Secure; SameSite=Strict` cookies, TLS 1.2+/AES-GCM.
- **Mappings:** CWE-287, CWE-327, CWE-614, NIST CSF `PR.DS`.

## 5. SSRF, Path Traversal, Deserialization & XXE (OWASP A08, A10)
- **Problem patterns:**
  - SSRF: `requests.get(request.json["url"])` or `fetch(req.body.webhookUrl)` without allowlist or metadata-IP blocking (`169.254.169.254`).
  - Path Traversal: `open(os.path.join(BASE_DIR, filename))` without `os.path.realpath` prefix check.
  - Deserialization: `pickle.loads(data)`, `yaml.load(data)` (without `SafeLoader`), `unserialize()`.
  - XXE: `xml.etree` / `lxml` with external entities enabled.
- **What good looks like:** URL allowlists + private-IP/metadata blocking, canonical path validation, JSON/SafeLoader only, `defusedxml`.

## 6. Security Misconfiguration, Headers & CORS (OWASP A05)
- **Problem patterns:**
  - `DEBUG = True` in production, stack traces returned in HTTP 500 responses.
  - `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true`.
  - Missing `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Content-Security-Policy`.
  - Missing CSRF protection on state-changing cookie-authenticated endpoints.
- **What good looks like:** `DEBUG = False`, generic error responses with correlation IDs, strict CORS origin allowlist, full security headers, CSRF tokens or `SameSite=Strict`.
