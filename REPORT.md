# secure-coding
# Security Architecture & Threat Model Report: Standalone Authentication Microservice

## 1. System Overview & CWE Mitigations
This project implements a standalone authentication microservice built with Python (Flask), SQLite, `bcrypt`, `PyJWT`, and `pyotp`. It isolates identity management and enforces defenses against common authentication vulnerabilities:

* **CWE-347 (Improper Verification of Cryptographic Signature):** Mitigated by strictly pinning `algorithms=["HS256"]` during JWT verification in `security.py`, rejecting unsigned (`alg:none`) and algorithm-confused tokens.
* **CWE-916 (Use of Password Hash With Insufficient Computational Effort):** Mitigated by hashing passwords with `bcrypt` (`rounds=12`) and unique per-user salts.
* **CWE-307 (Improper Restriction of Excessive Authentication Attempts):** Mitigated by tracking consecutive failed logins per user and enforcing a 5-minute account lockout (`HTTP 429`) after 5 failed attempts.
* **CWE-798 (Use of Hard-coded Credentials):** Mitigated by loading cryptographic signing keys from environment variables (`.env`) excluded from version control via `.gitignore`.

---

## 2. Token-Lifecycle Diagram
Every session issues a short-lived **Access Token (5 mins)** and a long-lived **Refresh Token (7 days)**, each tagged with a unique `jti` (JWT ID) to support immediate revocation.

```mermaid
stateDiagram-v2
    [*] --> Issued: POST /login (Valid Password + TOTP)
    
    state Issued {
        [*] --> AccessToken_Active: 5-min TTL
        [*] --> RefreshToken_Active: 7-day TTL
    }

    AccessToken_Active --> Used: GET /protected (Bearer Header)
    Used --> AccessToken_Active: Signature & jti Valid

    RefreshToken_Active --> Rotated: POST /refresh
    Rotated --> Revoked: Old Refresh jti added to Deny-List
    Rotated --> Issued: New Access + Refresh Pair Issued

    AccessToken_Active --> Revoked: POST /logout (jti added to Deny-List)
    RefreshToken_Active --> Revoked: POST /logout (jti added to Deny-List)

    AccessToken_Active --> Expired: 5-min TTL Passes
    RefreshToken_Active --> Expired: 7-day TTL Passes

    Revoked --> Rejected: Any Request -> 401 Unauthorized
    Expired --> Rejected: Any Request -> 401 Unauthorized
```

---

## 3. STRIDE Threat Model

| Endpoint | STRIDE Category | Threat Scenario | Implemented Mitigation |
| :--- | :--- | :--- | :--- |
| **`POST /register`** | **Tampering / Info Disclosure** | Attacker dumps database to read plaintext passwords or cracks weak MD5/SHA1 hashes. | Passwords hashed with salted `bcrypt` (`rounds=12`) before storage (CWE-916); minimum 8-character policy enforced. |
| **`POST /login`** | **Spoofing** | Automated credential stuffing or brute-force password guessing against a user account. | Account locks for 300 seconds (`429 Too Many Requests`) after 5 failed attempts (CWE-307); optional TOTP 2FA required. |
| **`POST /login`** | **Information Disclosure** | User enumeration via distinct error messages ("User not found" vs. "Wrong password"). | Generic `"Invalid credentials"` (`401`) returned regardless of whether the username or password failed. |
| **`GET /protected`** | **Tampering / Elevation of Privilege** | Attacker strips JWT signature and modifies header to `{"alg": "none"}` to impersonate another user. | `jwt.decode()` explicitly enforces `algorithms=["HS256"]` (CWE-347), immediately rejecting unsigned tokens. |
| **`POST /refresh`** | **Spoofing / Replay** | Stolen refresh token is replayed repeatedly after legitimate user rotates their session. | **Refresh Token Rotation:** Every `/refresh` call immediately revokes the used refresh token's `jti` in SQLite. |
| **`POST /logout`** | **Elevation of Privilege** | Stolen access token continues working until its 5-minute expiration even after user logs out. | `/logout` writes both access and refresh `jti` claims to the `revoked_tokens` deny-list table. |
| **`POST /enable-mfa`** | **Spoofing / Repudiation** | Unauthorized caller binds their own TOTP authenticator app to a victim's account. | Protected by `@require_access_token`; requires an active, authenticated session to generate a secret. |

---

## 4. Attacks We Tried and Why They Failed

### Attack 1: JWT `alg:none` Signature Stripping (CWE-347)
* **Method:** Captured a valid access token for `alice`, decoded the Base64URL header, replaced `"alg": "HS256"` with `"alg": "none"`, removed the cryptographic signature (`header.payload.`), and sent it to `GET /protected`.
* **Observed Result:** `HTTP 401 Unauthorized` — `{"error": "Invalid token: The specified alg value is not allowed"}`
* **Why It Failed:** In `security.py`, `jwt.decode(token, JWT_SECRET, algorithms=["HS256"])` enforces an explicit allow-list of algorithms. PyJWT refuses to parse any token that does not use `HS256` with a valid signature.

### Attack 2: Post-Logout Revoked Token Replay
* **Method:** Logged in as `alice`, called `POST /logout` to terminate the session, and immediately replayed both the old `access_token` against `GET /protected` and the old `refresh_token` against `POST /refresh`.
* **Observed Result:** `HTTP 401 Unauthorized` — `{"error": "Invalid token: Token has been revoked"}`
* **Why It Failed:** Even though neither token had reached its `exp` timestamp, `/logout` inserted their unique `jti` UUIDs into the `revoked_tokens` SQLite table. `verify_token()` queries this deny-list on every request and blocks revoked IDs.

### Attack 3: Online Brute-Force Password Attack (CWE-307)
* **Method:** Automated 6 consecutive `POST /login` requests against user `bob` with incorrect passwords.
* **Observed Result:** Attempts 1–5 returned `HTTP 401 Unauthorized`; Attempt 6 returned `HTTP 429 Too Many Requests` — `{"error": "Too many failed attempts. Account locked for 5 minutes."}`
* **Why It Failed:** Each failed password check increments `failed_attempts` in SQLite. Once the counter hits `MAX_FAILED_ATTEMPTS = 5`, `locked_until` is set to `now + 300s`, blocking all subsequent login attempts (even with the correct password) until the timer expires.

### Attack 4: Login Bypass Without MFA Code
* **Method:** After enabling TOTP MFA on `alice`'s account, attempted `POST /login` using `alice`'s valid password while omitting `totp_code` or sending an expired 6-digit code.
* **Observed Result:** `HTTP 401 Unauthorized` — `{"error": "Invalid or missing MFA TOTP code"}`
* **Why It Failed:** When `user["totp_secret"]` is populated in the database, `/login` validates the submitted 6-digit code against the current 30-second time window using `pyotp.TOTP(secret).verify()` before issuing any tokens.
