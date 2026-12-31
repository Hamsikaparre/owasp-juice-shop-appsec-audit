# owasp-juice-shop-appsec-audit
# Application Security Assessment Report: OWASP Juice Shop

* **Assessor:** Hamsika Parre
* **Role Target:** Application Security (AppSec) Analyst
* **Date:** December 31, 2026
* **Target Application:** OWASP Juice Shop (Authorized Educational Lab Environment)
* **Methodology:** Manual Web Application Penetration Testing & Source Code Review (OWASP Top 10)

> **Disclaimer:** This security assessment and source code review were conducted strictly within an authorized, intentionally vulnerable lab environment (OWASP Juice Shop) solely for educational and portfolio demonstration purposes.

---

## 1. Executive Summary
An Application Security assessment was conducted on the OWASP Juice Shop web application to identify critical vulnerabilities, evaluate real-world business impact, and provide actionable source-code remediations.

Testing identified **5 distinct vulnerabilities** spanning core **OWASP Top 10** categories, including **1 Critical**, **2 High**, and **2 Medium** severity findings. Most notably, an unauthenticated SQL Injection flaw in the login endpoint permits full administrative account takeover, while Broken Access Control (IDOR) in the basket API exposes private customer order histories.

### Summary of Findings

| ID | Vulnerability Title | OWASP Top 10 Category | Severity | CVSS v3.1 |
| :--- | :--- | :--- | :--- | :--- |
| **VULN-01** | Broken Access Control (IDOR) in Shopping Basket API | A01:2021 – Broken Access Control | **High** | 7.5 |
| **VULN-02** | SQL Injection Authentication Bypass in Login Endpoint | A03:2021 – Injection | **Critical** | 9.8 |
| **VULN-03** | DOM-Based Cross-Site Scripting (XSS) in Search Feature | A03:2021 – Injection | **Medium** | 6.1 |
| **VULN-04** | Sensitive Data Exposure via Unauthenticated `/ftp` Listing | A02:2021 – Cryptographic Failures | **High** | 7.5 |
| **VULN-05** | Security Misconfiguration: Exposed `/metrics` Telemetry | A05:2021 – Security Misconfiguration | **Medium** | 5.3 |

### Strategic Remediation Roadmap
1. **Immediate (0–7 Days):** Eliminate raw SQL string concatenation using parameterized ORM queries (`VULN-02`) and enforce server-side ownership validation on all user-scoped API endpoints (`VULN-01`).
2. **Short-Term (7–14 Days):** Remove explicit `bypassSecurityTrustHtml()` calls in the Angular frontend (`VULN-03`), disable directory indexing on `/ftp` (`VULN-04`), and restrict `/metrics` to internal monitoring networks (`VULN-05`).

---

## 2. Detailed Technical Findings & Remediations

### [VULN-01] Broken Access Control (IDOR) in Shopping Basket API
* **Severity:** High (CVSS v3.1: 7.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)
* **OWASP Category:** A01:2021 – Broken Access Control
* **Affected Endpoint:** `GET /rest/basket/{id}`

#### Description & Business Impact
The backend fails to verify whether the authenticated user owns the requested basket ID. By incrementing or decrementing the numeric `{id}` parameter in Burp Repeater, an authenticated user can enumerate and view private shopping cart items belonging to any other customer (`UserId: 2`, `UserId: 3`, etc.).

#### Steps to Reproduce
1. Authenticate into the application and intercept `GET /rest/basket/1` in Burp Suite.
2. Forward the request to **Burp Repeater**.
3. Modify the endpoint path from `GET /rest/basket/1` to `GET /rest/basket/3` and send the request.
4. Observe that the server returns `HTTP/2 200 OK` along with User 3's private basket contents (`"UserId": 3`).

![VULN-01 Burp Repeater Basket IDOR](vuln01_basket_idor.png)

*(Automated Python PoC available at `scripts/vuln01_basket_idor.py`)*

#### Root Cause & Source Code Remediation (`routes/basket.ts`)
* **Vulnerable Code:** Queries the database directly using `req.params.id` without validating session ownership.
```typescript
const id = req.params.id
BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
  .then((basket: BasketModel | null) => {
    res.json(utils.queryResultToJson(basket))
  })
```
* **Patched Code:** Validate that the authenticated user's basket ID (`user.bid`) matches the requested `id` before querying or returning data.
```typescript
const id = Number(req.params.id)
const user = security.authenticatedUsers.from(req)

if (!user || user.bid !== id) {
  return res.status(403).json({ status: 'error', message: 'Access denied: Unauthorized basket access.' })
}

BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
  .then((basket: BasketModel | null) => {
    res.json(utils.queryResultToJson(basket))
  })
```

---

### [VULN-02] SQL Injection (Authentication Bypass) in Login Endpoint
* **Severity:** Critical (CVSS v3.1: 9.8 — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
* **OWASP Category:** A03:2021 – Injection
* **Affected Endpoint:** `POST /rest/user/login`

#### Description & Business Impact
User-supplied input from the `email` parameter is concatenated directly into a raw SQL query without sanitization or parameterization. An unauthenticated attacker can inject `' OR 1=1--` to manipulate query logic and bypass authentication completely, obtaining a valid administrative JWT (`admin@juice-sh.op`).

#### Steps to Reproduce
1. Navigate to the login page (`/#/login`).
2. Enter `' OR 1=1--` into the **Email** field and any arbitrary string into the **Password** field.
3. Submit the form (or replay via Burp Suite `POST /rest/user/login`).
4. The server responds with `200 OK` and issues an active administrative session token.

![VULN-02 SQL Injection Login Bypass](vuln02_login_sqli.png)

*(Automated Python PoC available at `scripts/vuln02_login_sqli.py`)*

#### Root Cause & Source Code Remediation (`routes/login.ts`)
* **Vulnerable Code:** Uses raw string interpolation inside `models.sequelize.query()`.
```typescript
models.sequelize.query(
  `SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`,
  { model: UserModel, plain: true }
)
```
* **Patched Code:** Use Sequelize's parameterized ORM methods (`UserModel.findOne`) so user input is strictly treated as data.
```typescript
UserModel.findOne({
  where: {
    email: req.body.email || '',
    password: security.hash(req.body.password || ''),
    deletedAt: null
  }
})
```

---

### [VULN-03] DOM-Based Cross-Site Scripting (XSS) in Search Feature
* **Severity:** Medium (CVSS v3.1: 6.1 — `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`)
* **OWASP Category:** A03:2021 – Injection
* **Affected Parameter:** Search Bar (`#/search?q=...`)

#### Description & Business Impact
The search component renders URL query parameters directly into the DOM while explicitly bypassing Angular's built-in XSS sanitization. In a real-world attack scenario, an attacker could craft a malicious search link containing JavaScript to read a victim's JWT from `localStorage` and exfiltrate it to an external server, resulting in full session hijacking.

#### Steps to Reproduce
1. Click the search bar in the top navigation menu.
2. Enter the payload `<iframe src="javascript:alert('XSS')">` and press **Enter**.
3. Observe the browser executing the injected JavaScript and rendering the `XSS` alert pop-up.

![VULN-03 DOM XSS Alert Execution](vuln03_dom_xss.png)

*(Automated Python PoC available at `scripts/vuln03_dom_xss.py`)*

#### Root Cause & Source Code Remediation (`frontend/src/app/search-result/search-result.component.ts`)
* **Vulnerable Code:** Explicitly disables Angular's contextual escaping via `bypassSecurityTrustHtml()`.
```typescript
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
```
* **Patched Code:** Allow Angular's default `DomSanitizer` to automatically escape HTML characters.
```typescript
this.searchValue = queryParam
```

---

### [VULN-04] Sensitive Data Exposure via Unauthenticated `/ftp` Directory Listing
* **Severity:** High (CVSS v3.1: 7.5 — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`)
* **OWASP Category:** A02:2021 – Cryptographic Failures / Sensitive Data Exposure
* **Affected Endpoint:** `GET /ftp` and `GET /ftp/acquisitions.md`

#### Description & Business Impact
Directory indexing is enabled on the public `/ftp` route without authentication or access controls. Attackers automating directory enumeration (using tools like `ffuf` or Burp Intruder with common path wordlists such as `/ftp`, `/backup`, `/exports`, and `/dev`) can discover and download confidential merger plans (`acquisitions.md`), password databases (`incident-support.kdbx`), and customer order invoices.

#### Steps to Reproduce
1. Navigate directly to `/ftp` in the browser or send `GET /ftp` via Burp Repeater.
2. Observe the exposed directory index listing internal files.
3. Click `acquisitions.md` (`/ftp/acquisitions.md`) to view the confidential corporate acquisition document without authentication.

![VULN-04 Exposed FTP Directory Listing](vuln04_ftp_exposure.png)

*(Automated Python PoC available at `scripts/vuln04_ftp_exposure.py`)*

#### Root Cause & Source Code Remediation (`server.ts`)
* **Vulnerable Code:** Mounts `serveIndex` publicly on the `/ftp` route.
```typescript
app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true }))
```
* **Patched Code:** Disable directory listing completely, store sensitive documents outside public web roots, and enforce authentication middleware before serving files.
```typescript
// Disable serveIndex and enforce authentication + authorization checks
app.use('/ftp', security.isAuthorized(), express.static('private_storage'))
```

---


