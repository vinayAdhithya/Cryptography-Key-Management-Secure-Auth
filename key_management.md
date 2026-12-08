# Enterprise Cryptographic Key Management Architecture

> **RabTech Academy Internship — Task 05: Cryptography, Key Management & Secure Auth**  
> **Author:** Rushikesh Nirmal  
> **Focus:** Full Cryptographic Key Lifecycle, Envelope Encryption, Key Derivation Functions, and Governance

---

## 1. The 8-Stage Cryptographic Key Lifecycle

Cryptographic keys must be governed through an explicit state machine from initial creation to final cryptographic erasure. Failing to manage these stages results in key staleness, unmanaged exposures, or permanent data loss.

```
       [ 1. GENERATION ]
               │ (Hardware CSPRNG / FIPS 140-3 HSM)
               ▼
       [ 2. ACTIVATION ]
               │ (Time-bound activation window)
               ▼
    ┌──► [ 3. SECURE USAGE (OPERATIONAL) ]
    │          │ (Encrypt / Decrypt / Sign / Verify)
    │          │
    │          │ Periodic Schedule, Volume Limit, or Policy
    │          ▼
    │    [ 4. ROTATION ]
    │          │ (Issue new Key ID; Mark old Key as Retirement)
    │          ▼
    └─── [ 5. RETIREMENT (DECRYPT-ONLY) ]
               │ (Grace period: decrypt legacy data; no new encryptions)
               ▼
         [ 6. REVOCATION ]
               │ (Emergency compromise: immediate blacklist / CRL / OCSP)
               ▼
         [ 7. DESTRUCTION (CRYPTO-SHREDDING) ]
```

### Stage 1: Key Generation
- Generated strictly within a secure enclave (HSM or CSPRNG).
- Key parameters must adhere to modern NIST SP 800-57 guidelines:
  - Symmetric: Minimum 128-bit (AES-256 mandatory for long-term and post-quantum security).
  - Asymmetric: Minimum RSA 2048-bit (RSA 3072-bit or ECC Curve25519/P-384 recommended for new architectures).

### Stage 2: Activation & Association
- Keys are assigned a unique cryptographic identifier (`KeyID`) and metadata attributes:
  - `Algorithm`: `AES-256-GCM` or `RSA-PSS-SHA256`
  - `CreatedDate`: UTC timestamp
  - `ValidFrom`: Scheduled activation time
  - `ValidTo`: Scheduled retirement deadline
  - `AllowedOperations`: Explicit bitmask (`[ENCRYPT, DECRYPT]` or `[SIGN, VERIFY]`)

### Stage 3: Secure Usage (Operational Phase)
- Keys are strictly accessed via authenticated APIs (KMS / HSM).
- Private key material is never returned to the application client in plaintext.
- Rate limits and anomaly detection monitor usage metrics.

### Stage 4: Key Rotation
- Automated transition where a new active key version is instantiated (`KeyID:v2`).
- The previous key version (`KeyID:v1`) transitions immediately to `RETIRED`.

### Stage 5: Retirement (Decrypt-Only Phase)
- The retired key remains stored securely to allow read access to historical archives and database records encrypted under its tenure.
- The key is cryptographically blocked from performing any new encryption or signing operations.

### Stage 6: Revocation
- Triggered immediately upon suspected or confirmed compromise of key material, hosting servers, or custodians.
- Publicly signaled via Certificate Revocation Lists (CRLs) or real-time OCSP endpoints.
- Any signature or authorization verified with a revoked key is immediately rejected.

### Stage 7: Secure Destruction (Crypto-Shredding)
- When data retention schedules expire or all historical records have been re-encrypted under a newer key, the retired key must be destroyed permanently.
- Overwritten with cryptographically pseudo-random patterns across multiple passes in volatile memory.
- In HSMs, the physical storage slot or keystore keyblock is deleted permanently with hardware zeroization.

---

## 2. Envelope Encryption Architecture (KEK vs. DEK)

Encrypting all application data directly using a single master key stored in an HSM introduces severe performance bottlenecks, network latency, and exceeds KMS API rate limits. Enterprise architectures resolve this through **Envelope Encryption**.

```
+-----------------------------------------------------------------------------------------+
|                                    CLOUD KMS / HSM                                      |
|                                                                                         |
|       [ Key Encryption Key (KEK) - FIPS 140-3 Hardware Boundary (Never Leaves HSM) ]   |
+-----------------------------------------------------------------------------------------+
                     │                                                      ▲
  1. GenerateDataKey │                                    3. DecryptDataKey │
     (Returns DEK    │                                       (Only when     │
      in plaintext   │                                        reading       │
      & encrypted)   │                                        payload)      │
                     ▼                                                      │
+-----------------------------------------------------------------------------------------+
|                                APPLICATION PROCESS MEMORY                               |
|                                                                                         |
|  Plaintext DEK (Ephemeral) ──────► Encrypts Bulk Data (AES-256-GCM)                     |
|  [ Wiped immediately after use ]                                                        |
+-----------------------------------------------------------------------------------------+
                     │
                     ▼
+-----------------------------------------------------------------------------------------+
|                                  PERSISTENT DATABASE                                    |
|                                                                                         |
|  Stores: [ Encrypted DEK (Envelope) ] + [ Nonce / IV ] + [ Ciphertext ] + [ Auth Tag ]  |
+-----------------------------------------------------------------------------------------+
```

### Roles and Mechanics:
1. **Key Encryption Key (KEK / Root Master Key):**
   - Resides permanently inside the HSM / Cloud KMS.
   - Never exposed to application host memory.
   - Used exclusively to encrypt and decrypt smaller Data Encryption Keys.
2. **Data Encryption Key (DEK):**
   - A unique 256-bit symmetric key generated on-demand for a specific record, customer tenant, or file.
   - Used locally in application memory to perform high-throughput AES-256-GCM encryption.
   - Plaintext DEK is purged immediately from RAM after encryption (`memset` / garbage collection).
   - Encrypted DEK (wrapped ciphertext) is stored alongside the encrypted payload.

---

## 3. Cryptographic Key Derivation Functions (KDFs)

Directly using raw passwords, static strings, or single master keys across different cryptographic services is an anti-pattern. Instead, standardized KDFs derive pseudorandom, independent keys for specialized tasks.

### 3.1 HKDF (HMAC-based Extract-and-Expand KDF - RFC 5869)
Used when extracting high-entropy cryptographic keys from an existing high-entropy shared secret (e.g., Diffie-Hellman handshake, master symmetric key).
1. **Extract Stage:**
   $$\text{PRK} = \text{HMAC-Hash}(\text{salt}, \text{IKM})$$
   Extracts a pseudorandom key (PRK) from Input Keying Material (IKM).
2. **Expand Stage:**
   $$\text{OKM} = \text{HKDF-Expand}(\text{PRK}, \text{info}, L)$$
   Expands PRK to arbitrary length $L$ using domain-separation context strings (`info`), generating distinct encryption keys, MAC keys, and IVs from a single root secret.

### 3.2 PBKDF2 (Password-Based Key Derivation Function 2 - RFC 2898)
Used when deriving cryptographic keys from low-entropy, human-created passwords.
- Applies a pseudorandom function (e.g., HMAC-SHA256) alongside a cryptographic salt across thousands of iterations (e.g., $\ge 600,000$ iterations recommended by OWASP).
- Slows down brute-force attacks while generating 256-bit symmetric keys for local disk or database file encryption.

---

## 4. Governance, Access Control & Auditing

1. **Dual Control & Split Knowledge:**
   - No single systems administrator or developer possesses the authority or capability to perform administrative key operations.
   - Multi-party approval workflows are enforced before key destruction or export operations.
2. **Role-Based Access Control (RBAC):**
   - Compute instances executing encryption services receive IAM roles granting `kms:Encrypt` and `kms:GenerateDataKey`.
   - Compute instances executing decryption receive strictly conditioned `kms:Decrypt` access.
3. **Immutable Cryptographic Audit Trails:**
   - Every key operation (creation, encryption, decryption, rotation) emits structured audit telemetry (AWS CloudTrail, GCP Cloud Audit Logs) containing client IP, IAM caller ARN, cryptographic context, and timestamp.
