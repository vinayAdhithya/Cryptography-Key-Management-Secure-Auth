# Cryptography, Key Management & Secure Auth

> **RabTech Academy Internship — Task 05**  
> **Student Assessor:** Rushikesh Nirmal  
> **Domain:** Applied Cryptography, Key Lifecycle & Defensive Authentication  
> **Repository:** [https://github.com/RushikeshNirmal45/Task_05-Cryptography-Key-Management-Secure-Auth.git](https://github.com/RushikeshNirmal45/Task_05-Cryptography-Key-Management-Secure-Auth.git)

---

## 1. Objective

The objective of Task 05 is to implement, test, and document enterprise-grade cryptographic mechanisms and key governance architectures in strict compliance with modern security standards:
- Demonstrate **AES-256-GCM** authenticated encryption and decryption with cryptographically random, unique Initialization Vectors (IVs) and active tamper detection.
- Implement **RSA 2048-bit** asymmetric key generation, digital message signing using **RSA-PSS with SHA-256**, and tamper-evident signature verification.
- Implement adaptive password hashing using **bcrypt** with automatic 128-bit cryptographic salt generation, exponential cost factor calibration, and constant-time verification.
- Author exhaustive architectural documentation establishing best practices for cryptographic key management, envelope encryption, secret storage, key rotation lifecycles, and defense-in-depth authentication.

---

## 2. Requirements

This implementation satisfies all authoritative requirements set forth by RabTech Academy:
1. **Authenticated Symmetric Encryption:** AES-256-GCM with fresh 96-bit random IVs, round-trip verification, and tamper detection.
2. **Asymmetric Key Pairs & Signatures:** RSA-2048 key generation, RSA-PSS signature generation, public key verification, and modified-message failure handling.
3. **Adaptive Password Hashing:** bcrypt with automatic salting, cost factor 12 calibration, and constant-time password matching.
4. **Comprehensive Security Documentation:** Formal specifications covering key storage, envelope encryption, secret management, key rotation lifecycles, and secure authentication.
5. **No Fake / Fabricated Results:** Dual implementations in Python 3.12 and Node.js v24 executed locally with verbatim verification logs captured.
6. **Zero Secrets in Git:** Strict `.gitignore` policy excluding private keys (`*.pem`, `*.key`), credentials, and environment files.

---

## 3. Technologies

| Layer / Primitive | Python Implementation | Node.js Implementation | Standards / RFCs |
|---|---|---|---|
| **Runtime Environment** | Python 3.12.10 (64-bit) | Node.js v24.18.0 | - |
| **Symmetric AEAD** | `cryptography.hazmat` (AESGCM) | Native `node:crypto` | NIST SP 800-38D, FIPS 197 |
| **Asymmetric Signatures** | `cryptography.hazmat` (RSA-PSS) | Native `node:crypto` | RFC 8017 (PKCS#1 v2.2), FIPS 186-5 |
| **Password Hashing** | `bcrypt` (v5.0.0) | `bcryptjs` (v3.0.3) | Provos & Mazières (USENIX 1999) |
| **Randomness (CSPRNG)** | `os.urandom()` / Windows CNG | `crypto.randomBytes()` | NIST SP 800-90A |
| **Key Encoding** | PKCS#8 & SPKI PEM | PKCS#8 & SPKI PEM | RFC 5208, RFC 5280 |

---

## 4. AES-256-GCM

```
                           +------------------------+
                           |  Associated Data (AAD) |
                           +------------------------+
                                       |
                                       v
Plaintext ───► [ AES-CTR Mode ] ───► Ciphertext ───► [ GHASH Multiplier ] ───► Auth Tag (128-bit)
                      ▲                               (Galois Field GF(2^128))
                      │
           Key (256-bit) + IV (96-bit)
```

- **Why AES-256:** 256-bit key space provides $2^{256}$ search complexity, neutralizing classical brute-force and retaining 128 bits of post-quantum security against Grover's algorithm.
- **Why GCM (AEAD):** Simultaneously provides confidentiality via Counter (CTR) mode and integrity/authenticity via Galois Field ($GF(2^{128})$) GHASH multiplication. Completely eliminates padding oracle vulnerabilities (e.g., POODLE).
- **Why IV Uniqueness is Critical:** Nonce reuse with the same key allows XOR cancellation of ciphertexts and allows an adversary to mathematically recover the secret GHASH authentication key $H$ (Joux's Forbidden Attack).
- **Tamper Detection:** If an adversary flips even a single bit in the ciphertext, IV, or Associated Data, the engine raises an `InvalidTag` exception and safely discards all decrypted plaintext.

---

## 5. RSA-2048 Digital Signatures

```
[ Message M ] ──► [ SHA-256 Digest ] ──► [ RSA-PSS Padding (Random Salt) ] ──► Em
                                                                               │
                                                   Private Key (d, n) ────────►┴──► [ S = Em^d mod n ]
                                                                                            │
                                                                                            ▼
                                                                                Signature S (256 bytes)
```

- **Why RSA-2048:** Modulus length of 2048 bits ($n = p \cdot q$) provides 112 bits of symmetric security, resisting General Number Field Sieve (GNFS) factorization through 2030+.
- **Why RSA-PSS with SHA-256:** Probabilistic Signature Scheme (RFC 8017) provides provable security in the Random Oracle Model. Injects a randomized cryptographic salt into the signature, ensuring identical messages produce distinct signatures and defeating Bleichenbacher forgery attacks common in legacy PKCS#1 v1.5.
- **Tamper Detection:** Altering even a single character in the message causes signature verification to fail immediately.

---

## 6. bcrypt Password Hashing

```
Modular Crypt Format Breakdown:
$2b$12$lBZsdynsluaPnt6jJVpnN.j1i3hpm4mVLHQK3dX2MhEPPSEl2nk6m
│  │  │                     │
│  │  │                     └─► 31-character Blowfish ciphertext
│  │  └───────────────────────► 22-character 128-bit random salt
│  └──────────────────────────► Work Factor: Cost 12 (2^12 = 4,096 rounds)
└─────────────────────────────► Algorithm Identifier: $2b$ (Standard bcrypt)
```

- **Why bcrypt over Fast Hashes:** SHA-256 and MD5 are designed for high throughput (gigabytes/sec) and can be computed at billions of hashes per second on GPUs. bcrypt is based on Eksblowfish, deliberately consuming CPU and memory to make GPU/ASIC parallel brute-force attacks infeasible.
- **Automatic Salting:** Generates a fresh 128-bit CSPRNG salt for each password, defeating rainbow tables and ensuring duplicate passwords never share a hash.
- **Work Factor Calibration:** Configured to **Cost 12** ($2^{12} = 4,096$ rounds), executing in ~360ms–430ms, which aligns with the recommended 250ms–500ms server authentication latency budget.
- **Timing-Attack Resistance:** Employs constant-time byte comparisons to defeat side-channel latency profiling.

---

## 7. Key Management

Detailed in [keys/README.md](keys/README.md) and [docs/key_management.md](docs/key_management.md):
- **Envelope Encryption:** Key Encryption Keys (KEKs) reside exclusively within Hardware Security Modules (HSMs) or Cloud KMS (AWS KMS, GCP Cloud KMS, Azure Key Vault). Short-lived Data Encryption Keys (DEKs) are generated locally for bulk data and wiped immediately from RAM.
- **Filesystem Permissions:** Restricts access via POSIX `chmod 600` or Windows `icacls` inheritance stripping.
- **Key Separation:** Public keys are freely distributed; private keys are isolated within FIPS 140-3 Level 3 enclaves.
- **Disaster Recovery:** Multi-custodian $M$-of-$N$ threshold secret sharing (Shamir's Secret Sharing).

---

## 8. Secret Storage

Detailed in [docs/secret_storage.md](docs/secret_storage.md):
- **Zero Hardcoded Secrets Policy:** No passwords, private keys, or API tokens may ever be hardcoded in code or committed to Git.
- **Storage Tiering:** Migration from vulnerable static `.env` files to dedicated Secret Managers (HashiCorp Vault, AWS Secrets Manager).
- **Ephemeral Dynamic Secrets:** Database credentials provisioned with 1-hour TTLs that expire automatically.
- **Encryption Standards:** TLS 1.3 in transit and AES-256 envelope encryption at rest.

---

## 9. Key Rotation

Detailed in [docs/key_rotation.md](docs/key_rotation.md):
- **8-Stage Lifecycle:** Generation $\rightarrow$ Activation $\rightarrow$ Storage $\rightarrow$ Usage $\rightarrow$ Rotation $\rightarrow$ Retirement $\rightarrow$ Revocation $\rightarrow$ Destruction.
- **Rotation Triggers:** Enforces volume caps (max $2^{32}$ invocations under AES-GCM), periodic schedules (90-day DEKs, 365-day KEKs), custodian departure, or suspected compromise.
- **Key Versioning & Grace Period:** Prefixes ciphertexts with `KeyID` (`kid:v2:...`), enabling dual-phase transitions where active keys encrypt new data while retired keys service historical read queries.
- **Emergency Compromise Response:** 4-step rapid incident response: Isolate, Revoke, Re-key, and Forensic Audit.

---

## 10. Secure Authentication

Detailed in [docs/secure_authentication.md](docs/secure_authentication.md):
- **Rate Limiting:** Multi-tiered token bucket limiting requests per IP and per username account.
- **Progressive Delays:** Exponential backoff and adaptive CAPTCHA challenges to mitigate brute-force without causing Denial-of-Service via hard lockouts.
- **Multi-Factor Authentication:** TOTP (RFC 6238) and phishing-resistant FIDO2 / WebAuthn hardware keys.
- **Hardened Session Cookies:** `__Host-` cookies with `Secure`, `HttpOnly`, `SameSite=Strict`, and session ID rotation upon privilege change.
- **Credential Stuffing Defenses:** k-Anonymity breach checking against compromised password databases (HaveIBeenPwned API).
- **Safe Logging:** Automated redaction filters ensuring credentials, tokens, and authorization headers are never logged.

---

## 11. Project Structure

```
Task_05_Cryptography_Key_Management_Secure_Auth/
│
├── README.md                                  # Complete 16-section technical documentation
├── COMPLIANCE_CHECKLIST.md                    # 20-point RabTech requirement verification matrix
├── SECURITY.md                                # Threat model, cryptographic assumptions & security design
├── .gitignore                                 # Rigorous secret, key (*.pem, *.key), and artifact exclusions
│
├── python/
│   ├── aes_gcm_demo.py                        # Python AES-256-GCM encryption, decryption & tamper demo
│   ├── rsa_signature_demo.py                  # Python RSA-2048 keypair generation & RSA-PSS signing demo
│   ├── bcrypt_password_demo.py                # Python bcrypt salting, cost calibration & verification demo
│   └── requirements.txt                       # Python dependencies (cryptography>=50.0.1, bcrypt>=5.0.0)
│
├── node/
│   ├── aes_gcm_demo.js                        # Node.js native crypto AES-256-GCM AEAD demo
│   ├── rsa_signature_demo.js                  # Node.js native crypto RSA-2048 PSS signing & verification demo
│   ├── bcrypt_password_demo.js                # Node.js bcryptjs password hashing and verification demo
│   └── package.json                           # Node.js manifest and test scripts
│
├── keys/
│   └── README.md                              # Key protection, file perms, HSM/KMS, backup & revocation
│
├── docs/
│   ├── cryptography_overview.md               # Mathematical foundations, AES-GCM, RSA-PSS, bcrypt analysis
│   ├── key_management.md                      # Key lifecycle, envelope encryption (KEK/DEK), HKDF
│   ├── secret_storage.md                      # Secret managers, KMS/HSM, least privilege, zero-trust storage
│   ├── key_rotation.md                        # Lifecycle stages, rotation triggers, re-encryption strategies
│   └── secure_authentication.md               # Password policies, MFA (TOTP/FIDO2), session security, stuffing defense
│
├── tests/
│   └── README.md                              # Automated test runner instructions and assertion criteria
│
└── evidence/
    └── implementation_verification.md         # Verbatim stdout/stderr proof tables from actual runs
```

---

## 12. Installation

### Prerequisites
- Python 3.10+ (Tested on Python 3.12.10)
- Node.js 18+ (Tested on Node.js v24.18.0)
- Git 2.40+

### Python Setup
```bash
# Navigate to the repository root
cd "c:\Users\rushi\OneDrive\Documents\Task 05"

# Install Python dependencies
pip install -r python/requirements.txt
```

### Node.js Setup
```bash
# Navigate to the node directory and install dependencies
cd node
npm install
cd ..
```

---

## 13. Usage

Run individual demonstrations directly from the project root:

### Running Python Demonstrations
```bash
# 1. Run AES-256-GCM Authenticated Encryption Demo
python python/aes_gcm_demo.py

# 2. Run RSA 2048-bit Digital Signature Demo
python python/rsa_signature_demo.py

# 3. Run bcrypt Password Hashing Demo
python python/bcrypt_password_demo.py
```

### Running Node.js Demonstrations
```bash
# 1. Run AES-256-GCM Authenticated Encryption Demo
node node/aes_gcm_demo.js

# 2. Run RSA 2048-bit Digital Signature Demo
node node/rsa_signature_demo.js

# 3. Run bcrypt Password Hashing Demo
node node/bcrypt_password_demo.js
```

---

## 14. Testing

Automated assertions validate roundtrips, random IVs, tamper detection, signature verification, and password matching across both languages.

### Quick Test Commands
```bash
# Python: Run all 3 test suites sequentially
python python/aes_gcm_demo.py && python python/rsa_signature_demo.py && python python/bcrypt_password_demo.py

# Node.js: Run all 3 test suites sequentially
cd node && npm test && cd ..
```

All test assertions execute strictly in memory and return exit code `0`. Full captured execution evidence is documented in [evidence/implementation_verification.md](evidence/implementation_verification.md).

---

## 15. Security Notes

1. **No Hardcoded Secrets:** Private keys and symmetric keys are generated ephemerally via CSPRNG during script execution.
2. **Fail-Closed Design:** In AES-GCM and RSA-PSS, tampered inputs cause immediate termination and exception handling; no unverified plaintext is released.
3. **Defense Against Nonce Reuse:** Nonces are 96-bit cryptographically secure pseudo-random bytes generated freshly for every encryption.
4. **Side-Channel Mitigations:** All password comparisons utilize constant-time comparison algorithms.

---

## 16. Limitations

- **Educational Demonstration Scope:** The demonstration scripts execute in local memory to illustrate cryptographic primitives. In enterprise production, master keys must be provisioned inside Hardware Security Modules (HSMs) or Cloud KMS (AWS KMS / Azure Key Vault / GCP KMS).
- **bcrypt 72-Byte Limit:** bcrypt natively truncates passwords beyond 72 bytes due to Blowfish key schedule mechanics. For passwords exceeding 72 bytes, applications should pre-hash inputs using SHA-256 before passing to bcrypt, or adopt Argon2id.
- **Key Rotation System:** The key rotation mechanisms in `docs/key_rotation.md` provide architectural and operational governance standards; automated continuous background rotation workers require integration with active database engines and cloud KMS APIs.
