# FinVault — Web App VAPT & Remediation Lab

I built **FinVault**, a small Node.js, Express, and SQLite banking portal, to practice hands-on Application Security (AppSec) from start to finish. Instead of just running automated scanners on someone else's lab, I wanted to write a vulnerable app myself, manually find and exploit 6 common OWASP Top 10 bugs using **Burp Suite**, fix them properly in code, and retest everything to confirm the patches worked.

## Repo Branches
* **`vulnerable`** — The original unpatched version of the app with all 6 vulnerabilities active.
* **`main`** — The patched version where every vulnerability is fixed and verified.

You can compare both branches directly on GitHub to see the exact code changes I made for each fix.

---

## Tech Stack & Tools Used
* **Backend & DB:** Node.js, Express.js, SQLite3, `jsonwebtoken`, `cookie-parser`
* **Frontend:** HTML, CSS, Vanilla JavaScript
* **Testing Tools:** Burp Suite Community Edition (Proxy, HTTP History, Repeater), `curl`
* **Security Fixes:** Parameterized SQL queries, RBAC middleware, `helmet`, `express-rate-limit`, `dotenv`

---

## Summary of Findings & Fixes

| # | Vulnerability | OWASP Category | Severity | What Was Wrong | How I Fixed It | Retest |
|---|---|---|---|---|---|---|
| 1 | **SQL Injection (Login Bypass)** | A03: Injection | Critical | User input was concatenated directly into the SQL login query | Switched to parameterized queries (`?` placeholders) | Blocked (`401`) |
| 2 | **IDOR** | A01: Broken Access Control | High | `/api/transactions/:id` didn't check if the transaction belonged to the logged-in user | Added an ownership check (`row.user_id === req.user.id`) | Blocked (`403`) |
| 3 | **Stored XSS + Cookie Theft** | A03: Injection | High | Transaction notes were rendered with `innerHTML`, and JWT cookies weren't `HttpOnly` | Switched to `textContent` and added `HttpOnly` + `SameSite=Strict` cookie flags | Neutralized |
| 4 | **Broken Function Level Access Control** | A01: Broken Access Control | Critical | Any regular user could hit `/api/admin/users` and dump all accounts and plaintext passwords | Added `requireAdmin` middleware and removed passwords from the query | Blocked (`403`) |
| 5 | **Weak JWT Secret** | A07: Auth Failures | High | Hardcoded `'secret123'` allowed anyone to forge an `admin` token | Moved a 256-bit secret to `.env`, enforced `HS256`, and added 1h expiry | Blocked (`401`) |
| 6 | **No Rate Limiting / Missing Headers** | A05: Security Misconfiguration | Medium | `/api/login` allowed unlimited brute-force attempts and leaked `X-Powered-By: Express` | Added `express-rate-limit` (5 attempts / 15 min) and `helmet` security headers | Throttled (`429`) |

---

## Vulnerability Walkthrough & Screenshots

### 1. SQL Injection (Authentication Bypass)
Sending `admin' --` as the username commented out the password check in SQLite and logged me straight into the admin account.
![SQLi PoC](screenshots/01_sqli_poc.png)

### 2. IDOR (Viewing Another User's Private Transaction)
Logged in as `alice`, I sent `GET /api/transactions/101` to Burp Repeater and changed the ID to `102`, which exposed `bob`'s private salary transfer.
![IDOR PoC](screenshots/02_idor_poc.png)

**After Fix (Retest):** Requesting `102` now returns `403 Forbidden` along with the new `helmet` security headers.
![IDOR Retest](screenshots/07_retest_idor_403.png)

### 3. Stored XSS & Session Hijacking
Submitting an `<img src=x onerror=...>` payload in a transaction note executed JavaScript in the browser and leaked the session JWT via `document.cookie`.
![Stored XSS PoC](screenshots/03_xss_poc.png)

### 4. Broken Function Level Access Control
Using `alice`'s normal user cookie in Burp Repeater, I requested `GET /api/admin/users` and received the full user database, including plaintext passwords.
![BAC PoC](screenshots/04_bac_poc.png)

**After Fix (Retest):** The route now enforces `requireAdmin` and returns `403 Forbidden` for non-admin users.
![BAC Retest](screenshots/08_retest_bac_403.png)

### 5. Weak JWT Secret & Token Forgery
Because the JWT secret was hardcoded as `secret123`, I forged a valid `admin` token locally and used it in Repeater to access protected endpoints.
![JWT Forgery PoC](screenshots/05_jwt_poc.png)

### 6. Missing Rate Limiting & Security Headers
Firing 15 rapid failed login requests at `/api/login` returned `HTTP 401` every time with zero throttling.
![Rate Limit PoC](screenshots/06_ratelimit_poc.png)

**After Fix (Retest):** After 5 failed attempts, `express-rate-limit` blocks further requests with `HTTP 429 Too Many Requests`.
![Rate Limit Retest](screenshots/09_retest_ratelimit.png)

---

## How to Run Locally

```bash
# 1. Clone the repo
git clone [https://github.com/ankitkumar-0001/finvault-vapt.git](https://github.com/ankitkumar-0001/finvault-vapt.git)
cd finvault-vapt

# 2. Install packages
npm install

# 3. Set up your .env file
cp .env.example .env
# Open .env and add any random 64-character hex string for JWT_SECRET

# 4. Seed the SQLite database and start the server
node database.js
node server.js
```
The app will run at `http://localhost:3000`.

---

## What I Learned
* **Why `HttpOnly` matters:** Even if XSS happens, `HttpOnly` stops JavaScript from stealing the session cookie—and using `textContent` stops the XSS in the first place.
* **CSP debugging in real life:** Adding `helmet` initially broke my inline `onclick` login button because of strict `script-src-attr` rules. Debugging that taught me how Content Security Policy actually behaves in a browser.
* **Thinking like both a dev and a tester:** Fixing the bugs right after exploiting them made it much easier to understand *why* these vulnerabilities happen in real Express apps.