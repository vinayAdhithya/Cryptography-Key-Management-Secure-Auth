# Enterprise Secure Authentication Architecture

> **RabTech Academy Internship — Task 05: Cryptography, Key Management & Secure Auth**  
> **Author:** Rushikesh Nirmal  
> **Focus:** Defense-in-Depth Authentication, Password Lifecycle, MFA, Session Security, and Anti-Stuffing Controls

---

## 1. Executive Summary & Defensive Authentication Principles

Authentication is the mechanism by which an application definitively establishes the identity of an entity. Flaws in authentication architectures account for a vast percentage of data breaches (OWASP Top 10: *A07:2021-Identification and Authentication Failures*). 

A secure authentication system must be designed under the principle of **Defense-in-Depth**, operating under the assumption that passwords will be leaked from third-party services, users will choose predictable credentials, and network channels will be monitored.

---

## 2. Password Storage & Verification Architecture

```
User Input: "MySecretP@ss!" ──► [ Enforce Length & Breach Checks ]
                                            │
                                            ▼
                             [ bcrypt.hashpw(pass, salt, cost=12) ]
                                            │
                                            ▼
               Database Record: "$2b$12$lBZsdynsluaPnt6jJVpnN.j1i3hpm4mVL..."
```

### 2.1 Password Hashing & Salt Handling
- **Mandatory Algorithm:** **bcrypt** (or Argon2id for greenfield systems).
- **Automated Salting:** bcrypt automatically provisions a cryptographically secure 128-bit random salt for each hash. Never utilize manual, static, or application-wide salts ("peppers" may be applied as an additional HMAC layer outside the database).
- **Cost Factor Calibration:**
  - Recommended minimum work factor: **Cost 12** ($2^{12} = 4,096$ iterations).
  - Target authentication latency: **250ms to 500ms** per hash calculation on production hardware.
  - This latency imposes an imperceptible pause on a legitimate human user logging in, but forces an attacker attempting to brute-force a dumped table to wait billions of hours.

### 2.2 Timing-Attack Resistant Verification
Standard string equality checks (`string1 === string2`) abort as soon as the first non-matching character is encountered. Attackers measuring response latency at microsecond resolution can deduce character after character (a side-channel timing attack).
- **Mitigation:** Always verify passwords using constant-time comparison primitives (such as `bcrypt.checkpw()` or `crypto.timingSafeEqual()`), ensuring execution time is independent of input similarity.

---

## 3. Rate Limiting, Account Lockout & DoS Mitigation

Protecting authentication endpoints requires a careful balance between thwarting brute-force attacks and preventing distributed Denial-of-Service (DoS) against legitimate users.

```
+-----------------------------------------------------------------------------------------+
|                                    LOGIN REQUEST TIER                                   |
+-----------------------------------------------------------------------------------------+
                                         │
                                         ▼
+-----------------------------------------------------------------------------------------+
|                       MULTI-TIERED RATE LIMITING (REDIS TOKEN BUCKET)                   |
|                                                                                         |
|  - IP-Level Limit:        Max 20 attempts / minute per IP                               |
|  - Account-Level Limit:   Max 5 failed attempts / 15 minutes per username               |
+-----------------------------------------------------------------------------------------+
                                         │
                                         ▼
+-----------------------------------------------------------------------------------------+
|                          PROGRESSIVE DELAYS & ADAPTIVE CAPTCHA                          |
|                                                                                         |
|  - Failed Attempt 1-3:    Immediate response                                            |
|  - Failed Attempt 4-5:    Exponential backoff delay (2s, 4s, 8s) + Cloudflare Turnstile |
|  - Failed Attempt > 5:    Account lock notification sent to registered email            |
+-----------------------------------------------------------------------------------------+
```

### 3.1 The Account Lockout Dilemma
- **Vulnerability of Hard Lockouts:** If an application permanently locks an account after 5 failed attempts, an attacker with a list of corporate usernames can intentionally submit 5 wrong passwords for every employee, effectively locking out the entire enterprise workforce (Denial of Service).
- **Defensive Standard (Progressive Backoff):** Instead of permanent lockouts, enforce exponential sleep delays combined with risk-based challenge friction (e.g., CAPTCHA or out-of-band email verification link).

---

## 4. Multi-Factor Authentication (MFA) Standards

Passwords alone are insufficient for modern enterprise security. Every administrative and user authentication flow must support robust secondary factors.

### 4.1 Time-Based One-Time Passwords (TOTP - RFC 6238)
- Shared secret (160-bit base32 encoded) shared via QR code during initial enrollment.
- Calculates HMAC-SHA1 or HMAC-SHA256 over a 30-second epoch counter:
  $$C = \lfloor \frac{T - T_0}{30} \rfloor, \quad \text{TOTP} = \text{Truncate}(\text{HMAC}_K(C)) \pmod{10^6}$$
- Verifier accepts codes within a $\pm 1$ time window drift.

### 4.2 FIDO2 / WebAuthn (Hardware Security Tokens)
- Hardware tokens (YubiKey, Apple TouchID / FaceID, Windows Hello).
- Public-key cryptography over WebAuthn APIs.
- **Phishing-Resistant:** The browser binds the cryptographic challenge directly to the origin domain (`https://app.example.com`), completely preventing reverse-proxy phishing attacks (e.g., Evilginx).

---

## 5. Session Management & Cookie Hardening

```
+-----------------------------------------------------------------------------------------+
|                          SECURE SESSION COOKIE ATTRIBUTES                               |
+-----------------------------------------------------------------------------------------+
|  Set-Cookie: __Host-sid=a8f9c1...;                                                      |
|              Secure;              <-- Transmitted ONLY over TLS 1.3                     |
|              HttpOnly;            <-- Blocked completely from JavaScript (XSS Immune)   |
|              SameSite=Strict;     <-- Immune to Cross-Site Request Forgery (CSRF)       |
|              Path=/;              <-- Scoped to root application path                   |
|              Max-Age=86400;       <-- Absolute expiration (24 hours)                    |
+-----------------------------------------------------------------------------------------+
```

### 5.1 Session Lifecycle Rules:
1. **Session Fixation Defense:** Always invalidate and regenerate the session ID immediately upon successful user login or privilege elevation.
2. **Dual Timeouts:**
   - **Idle Timeout:** Invalidate session after 15–30 minutes of client inactivity.
   - **Absolute Timeout:** Force full re-authentication every 12–24 hours regardless of activity.
3. **Concurrent Session Control:** Allow users to view active sessions (IP, device, location) and terminate foreign sessions remotely.

---

## 6. Secure Password Reset Flows

Password recovery is historically one of the most targeted authentication vectors:

1. **Cryptographically Random One-Time Tokens:**
   - Generated via CSPRNG (`crypto.randomBytes(32)` - 256 bits of entropy).
2. **Stored As Hashes in Database:**
   - The raw token is sent exclusively in the email link (`https://app.example.com/reset?token=<RAW>`).
   - The database stores only the SHA-256 hash of the token:
     $$\text{StoredToken} = \text{SHA-256}(\text{RawToken})$$
   - If the database is compromised, the attacker cannot use dumped tokens to reset passwords.
3. **Strict Lifetime:** Token expires within 15 minutes.
4. **Single Use & Session Revocation:** Upon password change, the token is invalidated immediately, and all existing active sessions across all devices are terminated.

---

## 7. Credential Stuffing Defenses & Breach Checking

Adversaries routinely execute automated credential stuffing using billions of stolen credentials dumped on the dark web.

### 7.1 k-Anonymity Password Breach Checking (HaveIBeenPwned API)
When a user sets or updates their password:
1. Compute the SHA-1 hash of the candidate password:
   $$\text{SHA-1}(\text{"P@ssword123"}) = \text{CBFDAC6008F9CAB4083784CBD1874F76618D2A97}$$
2. Split hash into first 5 characters (prefix: `CBFDA`) and remaining 35 characters (suffix: `C6008...`).
3. Send ONLY the 5-character prefix to the API: `GET https://api.pwnedpasswords.com/range/CBFDA`.
4. The API returns all known compromised hash suffixes matching that 5-character prefix.
5. The application searches the returned list locally for its suffix. The external API **never learns the user's password or full hash**.
6. If matched, the user is required to select a different password.

---

## 8. Safe Logging & Zero-Secret Exposure

Production logging configurations must implement automated sanitization filters:

```python
# Application Logging Sanitization Filter
SENSITIVE_FIELDS = {
    "password", "new_password", "current_password", "token", 
    "authorization", "cookie", "secret", "private_key", "ssn"
}

def sanitize_log_payload(data: dict) -> dict:
    sanitized = {}
    for k, v in data.items():
        if any(sensitive in k.lower() for sensitive in SENSITIVE_FIELDS):
            sanitized[k] = "[REDACTED_BY_SECURITY_POLICY]"
        elif isinstance(v, dict):
            sanitized[k] = sanitize_log_payload(v)
        else:
            sanitized[k] = v
    return sanitized
```
- Never log raw passwords, Bearer tokens, or session IDs in access logs, debug dumps, or exception traces.
