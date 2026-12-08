# Cryptographic Key Rotation & Incident Response Architecture

> **RabTech Academy Internship — Task 05: Cryptography, Key Management & Secure Auth**  
> **Author:** Rushikesh Nirmal  
> **Operational Status:** *Architectural Specification & Implementation Framework. (Demonstration scripts in this repository model cryptographic mechanics; this document specifies enterprise production rotation standards).*

---

## 1. Executive Summary & Why Rotation is Mandatory

Cryptographic key rotation is the systematic replacement of active cryptographic keys with fresh, independently generated keys while preserving business continuity. Failing to implement systematic rotation introduces two severe cryptographic failure modes:

1. **Cryptanalytic Key Exhaustion (Ciphertext Volume Limits):**
   In modern block ciphers like AES-GCM, encrypting excessive volumes of data under the same key increases the statistical probability of collisions. NIST SP 800-38D explicitly warns that under a 96-bit random IV, no more than $2^{32}$ messages should ever be encrypted with a single AES-GCM key to keep collision probability below $2^{-32}$.
2. **Blast Radius Minimization:**
   If a cryptographic key remains active for five years without rotation, any compromise of that key exposes five years of historical data. With annual or quarterly rotation, an attacker's exposure window is bounded strictly to the validity period of that single rotated version.

---

## 2. Key Rotation Triggers

Enterprise key rotation strategies classify rotation events into two distinct categories:

```
                                  KEY ROTATION TRIGGERS
                                            │
               ┌────────────────────────────┴────────────────────────────┐
               ▼                                                         ▼
     [ PLANNED / PROACTIVE ]                                  [ UNPLANNED / REACTIVE ]
  - Cryptographic volume limit                             - Key custodian departure
  - Periodic policy (90 / 180 / 365 days)                  - Infrastructure compromise / breach
  - Regulatory compliance (PCI-DSS, HIPAA)                 - Source repository credential leak
  - Algorithm deprecation (e.g. RSA-1024 -> 2048)          - Cryptanalytic vulnerability disclosure
```

### 2.1 Volume-Based Triggers
- **AES-GCM:** Rotate before reaching $2^{32}$ encryptions under the same key.
- **TLS Session Resumption Tickets:** Rotate every 24 to 48 hours to preserve Perfect Forward Secrecy (PFS).

### 2.2 Time-Based Governance
- **Data Encryption Keys (DEKs):** Rotate automatically every 90 days.
- **Root Key Encryption Keys (KEKs):** Rotate automatically every 365 days within KMS.
- **Public/Private TLS Certificates:** Rotate every 90 days (aligned with Let's Encrypt and modern CA/Browser Forum baselines).

---

## 3. Key Versioning & Architectural Migration Patterns

To maintain uninterrupted read operations while rotating write keys, systems must employ explicit **Key Versioning** combined with a **Dual-Phase Transition**.

```
+-----------------------------------------------------------------------------------------+
|                                    APPLICATION TIER                                     |
+-----------------------------------------------------------------------------------------+
                     │                                                      ▲
       WRITE:        │                                        READ:         │
  Always uses Active │                                   Evaluates KeyID    │
   Version (v2)      │                                   Prefix & Decrypts  │
                     ▼                                                      │
+-----------------------------------------------------------------------------------------+
|                                ENCRYPTED STORAGE RECORDS                                |
|                                                                                         |
|  Record 1 (Legacy):   [ KeyID: v1 ] [ IV ] [ Ciphertext ] [ AuthTag ] ──► (Decrypted by v1)
|  Record 2 (New):      [ KeyID: v2 ] [ IV ] [ Ciphertext ] [ AuthTag ] ──► (Decrypted by v2)
+-----------------------------------------------------------------------------------------+
```

### 3.1 Metadata Prefixing (Key Identification)
Ciphertext payloads must always be serialized with their associated `KeyID` or version indicator:
$$\text{Storage Blob} = \text{KeyID} \mathbin{\Vert} \text{IV} \mathbin{\Vert} \text{Ciphertext} \mathbin{\Vert} \text{AuthTag}$$
- Example: `kid:app-2026-v2:dac53403fd8b77064a116dc3:1541a7f2...:d75d24e4...`
- When decrypting, the application parses `kid`, retrieves the corresponding key from the key cache/KMS, and executes decryption.

### 3.2 The Dual-Phase Grace Period
During scheduled rotation:
1. **Phase A (New Key Activation):** Key $v_2$ is generated. The encryption service immediately switches write operations to $v_2$.
2. **Phase B (Grace Window):** Key $v_1$ transitions to `RETIRED` (decrypt-only). Applications retain $v_1$ in memory to service legacy read queries.
3. **Phase C (Background Re-encryption):** An asynchronous batch worker queries records encrypted with $v_1$, decrypts them using $v_1$, re-encrypts them under $v_2$, and updates the database record.
4. **Phase D (Key Decommission):** Once zero records remain tied to $v_1$, key $v_1$ transitions to `DESTROYED`.

---

## 4. Emergency Compromise Response Framework

When a cryptographic key or private credential is leaked or suspected of being compromised, the following incident playbook is executed immediately:

```
[ STEP 1: ISOLATE ] ──► [ STEP 2: REVOKE ] ──► [ STEP 3: RE-KEY ] ──► [ STEP 4: FORENSICS ]
- Halt signing flows   - Blacklist KeyID      - Deploy clean KEK      - Audit CloudTrail
- Block API access     - Publish CRL / OCSP   - Rotate downstream     - Identify exfiltrated data
```

1. **Step 1: Emergency Blacklist & Revocation (T+0 to T+15m)**
   - Mark the compromised `KeyID` as `REVOKED` in KMS and secret stores.
   - For public-facing certificates, submit revocation requests to the Certificate Authority (CA) with revocation reason `keyCompromise`.
2. **Step 2: Emergency Replacement (T+15m to T+45m)**
   - Instantiate fresh master key $v_{\text{emergency}}$ in a sanitized HSM slot.
   - Re-deploy service configuration pointing to the sanitized key.
3. **Step 3: Access Revocation & Rotation of Downstream Credentials (T+45m to T+2h)**
   - Invalidate all active session tokens, JWTs, and refresh cookies signed by the compromised private key.
   - Rotate any API tokens or database credentials that were accessible to the compromised host.
4. **Step 4: Forensic Audit & Notification (T+2h to T+24h)**
   - Inspect KMS audit logs (e.g., AWS CloudTrail `Decrypt` requests) across the compromise window to establish exactly which ciphertext blobs were accessed.
   - Prepare breach notification disclosures in compliance with GDPR, HIPAA, or contractual requirements.

---

## 5. Audit Logging & Verification Criteria

All rotation actions must generate immutable cryptographic audit entries:
- **Event Name:** `KMS:RotateKey` or `KMS:ScheduleKeyDeletion`
- **Principal:** IAM Role / Admin ARN executing rotation
- **Source IP & Region:** Origin network metadata
- **Key ARN:** Target cryptographic resource
- **Old Key Version:** e.g., `arn:aws:kms:...:key/832a-v1`
- **New Key Version:** e.g., `arn:aws:kms:...:key/832a-v2`
- **Digital Signature of Audit Event:** Validates log integrity against tampering.
