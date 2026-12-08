# Security Architecture & Cryptographic Threat Model

> **RabTech Academy Internship — Task 05: Cryptography, Key Management & Secure Auth**  
> **Author:** Rushikesh Nirmal  
> **Security Policy Status:** Active Production Baseline

---

## 1. Scope & Security Design Philosophy

This document articulates the threat landscape, cryptographic assumptions, failure-handling mechanics, and secure defaults governing the applied cryptography, key management, and authentication components of this repository.

We operate under **Kerckhoffs's Principle**: the security of our implementation rests solely on maintaining key confidentiality, nonce freshness, and entropy quality, not on the secrecy of the underlying algorithms.

---

## 2. Threat Considerations & Adversary Model

We model an active, network-positioned adversary $\mathcal{A}$ possessing the capability to intercept, modify, replay, and inject network packets, as well as offline adversaries capable of acquiring database dumps:

| Threat Vector | Attack Mechanism | Cryptographic Defense Implemented |
|---|---|---|
| **Eavesdropping / Wiretapping** | Intercepting data transmitted over untrusted networks. | AES-256 symmetric encryption and TLS 1.3 channel protection. |
| **Ciphertext Bit-Flipping** | Modifying specific bits in transit to alter decrypted values. | Galois/Counter Mode (GCM) 128-bit GHASH authentication tag; rejects altered payloads prior to plaintext release. |
| **Padding Oracle Exploits** | Exploiting error messages from CBC padding checks (e.g. POODLE). | AEAD mode (AES-GCM) completely eliminates PKCS#7 block padding and padding oracle attack vectors. |
| **Nonce Reuse (Joux Attack)** | Reusing an IV with the same AES-GCM key exposes the keystream and authentication key $H$. | Enforces fresh 96-bit CSPRNG IVs (`os.urandom(12)` / `crypto.randomBytes(12)`) per encryption operation. |
| **Signature Forgery** | Forging transactions using public keys or padding exploits. | RSA-2048 using randomized RSA-PSS padding with SHA-256 and MGF1, preventing Bleichenbacher forgeability. |
| **Rainbow Table / Dict Attacks** | Precomputing hashes of common passwords to reverse database dumps. | bcrypt automatic 128-bit CSPRNG salt generation renders precomputed dictionary tables mathematically useless. |
| **GPU / ASIC Hash Cracking** | Computing billions of digests per second on leaked hashes. | bcrypt memory and CPU hardness with configurable exponential work factor (cost 12 = 4,096 rounds). |
| **Timing Side-Channel Attacks** | Measuring string comparison duration to extract secrets byte-by-byte. | Constant-time comparison algorithms (`bcrypt.checkpw()` / `crypto.timingSafeEqual()`). |
| **Credential Stuffing** | Replaying username/password pairs stolen from third-party breaches. | k-Anonymity breach checking (HaveIBeenPwned API), rate limiting, and multi-factor authentication (MFA). |

---

## 3. Cryptographic Assumptions & Security Margins

1. **Hardness of Integer Factorization:** RSA-2048 security assumes that factoring the product $n = p \cdot q$ of two 1024-bit primes remains computationally intractable for adversaries using the General Number Field Sieve (GNFS).
2. **AES Security Margin:** AES-256 assumes that no shortcut attacks exist with complexity lower than $2^{256}$ operations. Against quantum computers running Grover's algorithm, AES-256 retains an effective security margin of 128 bits.
3. **Collision Resistance of SHA-256:** Assumes finding any two distinct inputs $m_1 \neq m_2$ such that $\text{SHA-256}(m_1) = \text{SHA-256}(m_2)$ requires $2^{128}$ operations (Birthday Bound).
4. **CSPRNG Unpredictability:** Assumes the host operating system kernel entropy pool (`/dev/urandom`, `CryptGenRandom`, `BCryptGenRandom`) cannot be predicted or backtracked by an attacker without root privilege.

---

## 4. Failure Handling & Fail-Closed Principles

Security systems must fail securely when exceptional conditions occur:

```
[ Inbound Ciphertext ] ──► [ Authenticate GHASH Tag ]
                                  │
         ┌────────────────────────┴────────────────────────┐
         │ Tag Matches                                     │ Tag Mismatched / Corrupt
         ▼                                                 ▼
[ Release Decrypted Plaintext ]                 [ FAIL CLOSED IMMEDIATELY ]
                                                - Raise InvalidTag Exception
                                                - Wipe intermediate buffers
                                                - Emit Security Audit Log
                                                - Return generic error: "Decryption failed"
```

1. **Zero Plaintext Release on Verification Failure:** If an authentication tag or digital signature check fails, the cipher engine completely discards all intermediate buffers and returns an authentication failure. Plaintext is never returned to the caller.
2. **Generic Error Messages:** Applications must never reveal *why* authentication failed to the client (e.g., avoid distinguishing between "invalid ciphertext", "bad tag", or "unknown key"). A generic "Cryptographic verification failed" message prevents oracle probing.

---

## 5. Distinction: Demonstration Code vs. Enterprise Infrastructure

> [!NOTE]
> The scripts in `python/` and `node/` are educational, secure-by-design utility implementations demonstrating applied cryptographic primitives, parameter handling, and verification algorithms. 

When transitioning to enterprise production, the following architectural upgrades are required:

| Feature | Educational Repository Demo | Enterprise Production Architecture |
|---|---|---|
| **Key Generation** | Local process memory (`os.urandom`) | FIPS 140-3 Level 3 Hardware Security Module (HSM). |
| **Key Storage** | Ephemeral process memory / In-memory variables | Cloud KMS (AWS KMS, GCP Cloud KMS, Azure Key Vault). |
| **Private Key Signing** | Performed in Python/Node process space | Remote cryptographic operation within HSM boundary (private key never leaves HSM). |
| **Secret Management** | Local demo constants / mock credentials | Dynamic secret vault with automated 30-day rotation (HashiCorp Vault, AWS Secrets Manager). |
| **Auditing** | Console standard output (`stdout`) | Immutable centralized SIEM log shipping (Splunk, AWS CloudTrail, Datadog). |

---

## 6. Vulnerability Disclosure Policy

If you discover a security vulnerability within this project, please adhere to responsible disclosure guidelines:
1. Do NOT open a public GitHub issue.
2. Email detailed reproduction steps and threat analysis to the repository maintainer: `rushikeshnirmal45@gmail.com`.
3. Provide up to 90 days for remediation before public disclosure.
