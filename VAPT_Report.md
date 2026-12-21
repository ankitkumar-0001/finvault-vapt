# Web Application Vulnerability Assessment & Penetration Testing (VAPT) Report

**Target Application:** FinVault Banking Portal (Node.js / Express / SQLite)  
**Assessment Type:** Manual Grey-Box VAPT & Code-Level Remediation  
**Assessor:** Ankit Kumar Sah  
**Date:** December 21, 2026  
**Tools Used:** Burp Suite Community Edition (Proxy, HTTP History, Repeater), `curl`  

---

## 1. Executive Summary

A manual security assessment was conducted on **FinVault**, a custom-built Node.js/Express banking web application, to identify vulnerabilities mapped to the **OWASP Top 10 (2021)**. 

The assessment uncovered **6 security vulnerabilities**: **2 Critical**, **3 High**, and **1 Medium**. Every finding was manually exploited to confirm impact, remediated directly in the application source code on the `main` branch, and verified through full retesting.

### Risk Summary

| Severity | Count | Status After Retest |
|---|---|---|
| **Critical** | 2 | 2 Fixed |
| **High** | 3 | 3 Fixed |
| **Medium** | 1 | 1 Fixed |
| **Total** | **6** | **100% Remediated** |

---

## 2. Detailed Findings & Remediation

### Finding 1: SQL Injection (Authentication Bypass)
* **Severity:** Critical | **OWASP:** A03:2021 – Injection
* **Affected Endpoint:** `POST /api/login`
* **Description:** User-supplied `username` and `password` values were concatenated directly into a raw SQLite query string, allowing an attacker to alter query logic.
* **Proof of Concept:** Submitting `admin' --` as the username with any password commented out the password check and granted immediate administrative access.
* **Remediation:** Replaced raw string concatenation with parameterized queries (`?` placeholders) using `sqlite3`.
* **Retest Result:** **Fixed.** Submitting `admin' --` now returns `HTTP 401 Unauthorized` (`Invalid credentials`).

---

### Finding 2: Broken Function Level Access Control (BFLAC)
* **Severity:** Critical | **OWASP:** A01:2021 – Broken Access Control
* **Affected Endpoint:** `GET /api/admin/users`
* **Description:** The administrative endpoint lacked role-based access control (RBAC) verification and returned plaintext passwords for all registered users.
* **Proof of Concept:** Sending `GET /api/admin/users` in Burp Repeater with a standard user (`alice`) session cookie returned the complete user table, including credentials.
* **Remediation:** Implemented `requireAdmin` middleware to verify `req.user.role === 'admin'` and restricted the SQL `SELECT` statement to exclude password fields.
* **Retest Result:** **Fixed.** Requests from non-admin users now return `HTTP 403 Forbidden`.

---

### Finding 3: Insecure Direct Object Reference (IDOR)
* **Severity:** High | **OWASP:** A01:2021 – Broken Access Control
* **Affected Endpoint:** `GET /api/transactions/:id`
* **Description:** The endpoint retrieved transaction records solely by numeric ID without verifying whether the record belonged to the authenticated user.
* **Proof of Concept:** Authenticated as `alice`, changing the transaction ID from `101` to `102` in Burp Repeater exposed `bob`'s private transaction details.
* **Remediation:** Enforced server-side ownership validation (`row.user_id === req.user.id`) before returning transaction data.
* **Retest Result:** **Fixed.** Unauthorized requests to `/api/transactions/102` now return `HTTP 403 Forbidden`.

---

### Finding 4: Stored Cross-Site Scripting (XSS) & Session Hijacking
* **Severity:** High | **OWASP:** A03:2021 – Injection
* **Affected Endpoint:** `POST /api/transactions` & `public/index.html`
* **Description:** Transaction notes were rendered into the DOM using `innerHTML` without sanitization. Additionally, the JWT session cookie lacked the `HttpOnly` flag.
* **Proof of Concept:** Submitting `<img src=x onerror="alert('XSS! Cookie: ' + document.cookie)">` as a transaction note executed arbitrary JavaScript on page load and exfiltrated the session JWT.
* **Remediation:** Replaced `innerHTML` with `textContent` for safe output encoding and configured session cookies with `HttpOnly` and `SameSite=Strict` flags.
* **Retest Result:** **Fixed.** The stored payload now renders safely as plain text with zero script execution.

---

### Finding 5: Weak JWT Secret & Token Forgery
* **Severity:** High | **OWASP:** A07:2021 – Identification and Authentication Failures
* **Affected Component:** JWT Signing & Verification (`server.js`)
* **Description:** Tokens were signed with a hardcoded weak secret (`secret123`), enabling offline brute-forcing and arbitrary privilege escalation via forged tokens.
* **Proof of Concept:** Forged an `admin` JWT locally using `secret123` and successfully authenticated against protected endpoints in Burp Repeater.
* **Remediation:** Migrated to a 256-bit cryptographically random `JWT_SECRET` stored in `.env`, enforced `HS256` algorithm verification, and set a 1-hour token expiration.
* **Retest Result:** **Fixed.** Forged and tampered tokens are rejected with `HTTP 401 Unauthorized` (`Invalid or expired token`).

---

### Finding 6: Missing Rate Limiting & Security Headers
* **Severity:** Medium | **OWASP:** A05:2021 – Security Misconfiguration
* **Affected Component:** `POST /api/login` & Global HTTP Headers
* **Description:** The login endpoint had no brute-force throttling, and responses leaked `X-Powered-By: Express` while missing standard browser security headers.
* **Proof of Concept:** Executed 15 consecutive failed login attempts via `curl`; all 15 returned `HTTP 401` with no lockout or throttling.
* **Remediation:** Configured `express-rate-limit` on `/api/login` (max 5 requests per 15 minutes) and added `helmet` to enforce `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options: SAMEORIGIN`, and hide `X-Powered-By`.
* **Retest Result:** **Fixed.** Attempts 6–15 immediately returned `HTTP 429 Too Many Requests`, and all hardened headers were confirmed in Burp Repeater.

---

## 3. Conclusion

All 6 vulnerabilities identified during the assessment have been remediated and verified. The full before-and-after code diff is maintained in Git between the `vulnerable` and `main` branches for auditability.