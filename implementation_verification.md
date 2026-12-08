# Implementation Verification & Cryptographic Test Evidence

> **RabTech Academy Internship — Task 05: Cryptography, Key Management & Secure Auth**  
> **Author:** Rushikesh Nirmal  
> **Verification Mandate:** *Zero Fabricated Evidence. All results recorded below are direct verbatim outputs from actual runtime test executions on Python 3.12 and Node.js v24.18.*

---

## 1. Master Verification Summary Table

| Component | Test Case Description | Expected Result | Actual Result | Status | Environment |
|---|---|---|---|---|---|
| **AES-256-GCM** | 256-bit Key & 96-bit IV Generation | Cryptographically random keys/nonces generated | Key: 32 bytes, IV: 12 bytes | **PASS** | Python 3.12 & Node.js 24 |
| **AES-256-GCM** | Encrypt / Decrypt Round-trip | `decrypted_plaintext == original_plaintext` | Identical match confirmed (`True`) | **PASS** | Python 3.12 & Node.js 24 |
| **AES-256-GCM** | Nonce Uniqueness Check | Two encryptions produce distinct IVs | $IV_1 \neq IV_2$ (`True`) | **PASS** | Python 3.12 & Node.js 24 |
| **AES-256-GCM** | Ciphertext Tamper Detection | Bit-flipped ciphertext safely rejected | `InvalidTag` / Auth failure exception caught | **PASS** | Python 3.12 & Node.js 24 |
| **AES-256-GCM** | AAD Tamper Detection | Modified associated data safely rejected | `InvalidTag` / Auth failure exception caught | **PASS** | Python 3.12 & Node.js 24 |
| **RSA-2048** | Keypair Generation | 2048-bit modulus, $e=65537$ | Modulus: 2048 bits, $e=65537$ | **PASS** | Python 3.12 & Node.js 24 |
| **RSA-2048** | Digital Signature Generation | Valid 256-byte RSA-PSS signature | 256 bytes (2048-bit) signature generated | **PASS** | Python 3.12 & Node.js 24 |
| **RSA-2048** | Authentic Signature Verification | Public key successfully validates signature | Verification returned `True` | **PASS** | Python 3.12 & Node.js 24 |
| **RSA-2048** | Modified Message Detection | Altered message fails verification | `InvalidSignature` / `verify() === false` | **PASS** | Python 3.12 & Node.js 24 |
| **RSA-2048** | Corrupted Signature Detection | Altered signature bytes safely rejected | `InvalidSignature` / `verify() === false` | **PASS** | Python 3.12 & Node.js 24 |
| **RSA-2048** | Private Key Protection | Private key material excluded from Git | Kept in memory; excluded via `.gitignore` | **PASS** | Verified |
| **bcrypt** | Password Hash Generation | Modular Crypt Format (`$2b$12$...`) | Valid hash generated with cost 12 | **PASS** | Python 3.12 & Node.js 24 |
| **bcrypt** | Salt Provisioning & Uniqueness | Unique 128-bit salt per invocation | Identical password produces distinct hashes | **PASS** | Python 3.12 & Node.js 24 |
| **bcrypt** | Correct Password Verification | Legitimate password matches stored hash | `checkpw()` returned `True` | **PASS** | Python 3.12 & Node.js 24 |
| **bcrypt** | Incorrect Password Rejection | Wrong password rejected safely | `checkpw()` returned `False` | **PASS** | Python 3.12 & Node.js 24 |
| **bcrypt** | Work Factor Calibration | Calibrated within 250–500ms budget | Cost 12 executed in ~369ms (Py) / ~432ms (Node) | **PASS** | Python 3.12 & Node.js 24 |

---

## 2. Verbatim Execution Evidence: Python 3.12

### 2.1 AES-256-GCM Verification (`python python/aes_gcm_demo.py`)
```
================================================================================
RABTECH TASK 05: AES-256-GCM AUTHENTICATED ENCRYPTION DEMONSTRATION
================================================================================

[STEP 1] Generating Cryptographically Secure 256-bit (32-byte) AES Key...
  [+] Key Generated: 2ef3179118dc7769...[REDACTED 256-bit KEY]
  [+] Key Length:    32 bytes (256 bits)

[STEP 2] Preparing Test Payload...
  [+] Original Plaintext: 'RabTech-Internship: Confidential Cryptographic Payload - Task 05'
  [+] Plaintext Length:   64 bytes
  [+] Associated Data:    'context=rabtech-assessment-v1;user_id=10492' (Authenticated, not encrypted)

[STEP 3] Performing AES-256-GCM Encryption with Fresh Random IV...
  [+] Generated IV (Nonce): 57fd5205a16a5d6ac697f311 (12 bytes / 96 bits)
  [+] Ciphertext (Raw):     e304989669a0510f3aea7cbf92ec5845e4a5bd2580dde4a0fed66f96b05a3628b067392b41fb3ae876a3ed23a1ab8ceb3e8f96fffc56d2033444ecf63a7f7bbb (64 bytes)
  [+] Authentication Tag:   e9e7a65ce9c995de8b23adf4f74a809f (16 bytes / 128 bits)
  [+] Total Encrypted Blob: e304989669a0510f3aea7cbf92ec5845e4a5bd2580dde4a0fed66f96b05a3628b067392b41fb3ae876a3ed23a1ab8ceb3e8f96fffc56d2033444ecf63a7f7bbbe9e7a65ce9c995de8b23adf4f74a809f (80 bytes)

[STEP 3b] Demonstrating Nonce Uniqueness (Re-encrypting same payload)...
  [+] Second IV (Nonce):    4af202a2543f4878d2aa931c
  [+] IVs Are Unique:       True (Strict compliance: Never reuse nonce with same key)

[STEP 4] Performing Decryption & Verification of Valid Payload...
  [+] Decryption Output: 'RabTech-Internship: Confidential Cryptographic Payload - Task 05'
  [+] Verification:       decrypted_plaintext == original_plaintext -> True
  [PASS] AES-256-GCM Round-trip Succeeded.

[STEP 5] Demonstrating Integrity & Authenticity Failure on Tampered Ciphertext...
  [!] Adversary injected bit-flip into ciphertext:
      Original Byte 0: e3 -> Tampered Byte 0: 1c
  [*] Attempting decryption of tampered payload...
  [PASS] Cryptographic library caught InvalidTag exception!
  [PASS] Tampered ciphertext was safely rejected without leaking plaintext.

[STEP 6] Demonstrating Authenticity Failure on Tampered Associated Data...
  [*] Attempting decryption with tampered AAD: 'context=rabtech-assessment-v1;user_id=99999'...
  [PASS] InvalidTag raised for tampered Associated Data (AAD integrity enforced).

================================================================================
ALL AES-256-GCM TEST ASSERTIONS PASSED SUCCESSFULLY
================================================================================
```

### 2.2 RSA-2048 Digital Signature Verification (`python python/rsa_signature_demo.py`)
```
================================================================================
RABTECH TASK 05: RSA 2048-BIT DIGITAL SIGNATURE DEMONSTRATION
================================================================================

[STEP 1] Generating RSA 2048-bit Key Pair (e = 65537)...
  [+] Modulus Size:         2048 bits
  [+] Public Exponent (e):  65537
  [PASS] RSA-2048 Key Pair Generated.

[STEP 1b] Public Key Representation (Safe to distribute / commit):
  -----BEGIN PUBLIC KEY-----
  MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA3KSYX8RO9rCVFCydOAAe ... [TRUNCATED 451 BYTES PEM]
  -----END PUBLIC KEY-----
  [NOTE] Private key is retained purely in memory and NEVER committed to disk/Git.

[STEP 2] Preparing Test Message to Sign...
  [+] Message Content: 'RabTech-Task-05-Authorization: Rushikesh Nirmal approved financial transaction ID #83921'
  [+] Message Length:  88 bytes

[STEP 3] Signing Message with Private Key using RSA-PSS + SHA-256 + MGF1...
  [+] Signature Length: 256 bytes (2048 bits)
  [+] Signature Hex:    82250f6162b4bd7abcb9d21d571f0971...[TRUNCATED 256 BYTES]
  [PASS] Digital Signature Generated Successfully.

[STEP 3b] Demonstrating RSA-PSS Probabilistic Salt (Re-signing same message)...
  [+] Second Signature: 63172eb6861bfcce5cdff4b93657087b...
  [+] Signatures Differ: True (RSA-PSS random salt prevents correlation)

[STEP 4] Verifying Digital Signature with Public Key...
  [+] Verification Result: True
  [PASS] Authentic Signature Verified: Message integrity and non-repudiation confirmed.

[STEP 5] Modifying Message and Testing Tamper Detection...
  [!] Adversary Tampered Message: 'RabTech-Task-05-Authorization: Rushikesh Nirmal approved financial transaction ID #99999'
  [*] Attempting verification of tampered message against original signature...
  [PASS] Verification failed with cryptography.exceptions.InvalidSignature!
  [PASS] Tampered message detected: Signature does NOT match altered content.

[STEP 6] Testing Corrupted Signature Detection...
  [*] Attempting verification with corrupted signature bytes...
  [PASS] Corrupted signature safely rejected.

================================================================================
ALL RSA 2048-BIT SIGNATURE TEST ASSERTIONS PASSED SUCCESSFULLY
================================================================================
```

### 2.3 bcrypt Password Hashing Verification (`python python/bcrypt_password_demo.py`)
```
================================================================================
RABTECH TASK 05: BCRYPT SECURE PASSWORD HASHING DEMONSTRATION
================================================================================

[STEP 1] Hashing Demo Password with bcrypt (Work Factor = 12)...
  [NOTE] Plaintext password is never printed in full or stored in plain form.
  [+] Password Length:     31 characters
  [+] Work Factor (Cost):   12 (2^12 = 4096 iterations)
  [+] Hashing Duration:     369.33 ms
  [+] Generated Hash:       $2b$12$pF9j3L0z5GQrPNXCkuy2LuGdxMR4gBIommuRoEyeyyMHeDu5ObJsW
  [PASS] Password Hash Generated.

[STEP 2] Dissecting bcrypt Modular Crypt Format Anatomy:
  [+] Prefix         : $2b$ (bcrypt identifier)
  [+] Work Factor    : 12 (2^12 = 4,096 iterations)
  [+] Salt           : pF9j3L0z5GQrPNXCkuy2Lu (128-bit encoded salt)
  [+] Hash Checksum  : GdxMR4gBIommuRoEyeyyMHeDu5ObJsW (Blowfish cipher output)

[STEP 3] Demonstrating Automatic Salt Uniqueness:
  [*] Hashing the exact same password a second time...
  [+] First Hash:  $2b$12$pF9j3L0z5GQrPNXCkuy2LuGdxMR4gBIommuRoEyeyyMHeDu5ObJsW
  [+] Second Hash: $2b$12$bdrSYqxb.IZ4aXbH7jVD0uJmV4Y2HsTsb.NzsViWGV/yoq3tP.MI2
  [+] Hashes Differ: True (Unique salt generated per invocation)
  [PASS] Salt Uniqueness Confirmed: Eliminates rainbow tables & duplicate collisions.

[STEP 4] Verifying Legitimate Password...
  [+] Verification Time:   368.49 ms
  [+] Verification Result: True
  [PASS] Legitimate Password Verified Successfully.

[STEP 5] Testing Rejection of Incorrect Password...
  [*] Attempting verification with incorrect candidate...
  [+] Verification Result: False
  [PASS] Incorrect Password Correctly Rejected (Constant-Time Safe Comparison).

[STEP 6] Calibrating Work Factor (Production Benchmarks):
  [+] Cost  8 (2^ 8 =   256 rounds):   22.97 ms
  [+] Cost 10 (2^10 =  1024 rounds):   91.00 ms
  [+] Cost 12 (2^12 =  4096 rounds):  369.85 ms
  [INFO] Recommended Production Baseline: Cost 12 (target 250-500ms latency budget).

================================================================================
ALL BCRYPT PASSWORD HASHING TEST ASSERTIONS PASSED SUCCESSFULLY
================================================================================
```

---

## 3. Verbatim Execution Evidence: Node.js v24.18

### 3.1 Node.js AES-256-GCM Verification (`node node/aes_gcm_demo.js`)
```
================================================================================
RABTECH TASK 05: AES-256-GCM DEMONSTRATION (NODE.JS)
================================================================================

[STEP 1] Generating Cryptographically Secure 256-bit AES Key...
  [+] Key Generated: 653be51004fc1db6...[REDACTED 256-bit KEY]
  [+] Key Length:    32 bytes (256 bits)

[STEP 2] Preparing Test Payload...
  [+] Plaintext:       'RabTech-Internship: Confidential Cryptographic Payload - Task 05'
  [+] Plaintext Len:   64 bytes
  [+] Associated Data: 'context=rabtech-node-demo;user_id=88312' (Authenticated, not encrypted)

[STEP 3] Performing AES-256-GCM Encryption with Fresh Random IV...
  [+] Generated IV:   c2de2c1b152b968059f7c51f (12 bytes / 96 bits)
  [+] Ciphertext:     fb0b4497756f2b8bdf8b698693ea47a0e8b31caaff57038d43d081db596cbed61b67daa3f3d289f826e1bc770f0e1d47cc7df9236bcf69a239ae4f5c39c5387a (64 bytes)
  [+] Auth Tag:       accaf5901725721828ec7b6fb1387277 (16 bytes / 128 bits)

[STEP 3b] Demonstrating Nonce Uniqueness (Re-encrypting same payload)...
  [+] Second IV:      61879215e445d0eab56653f8
  [+] Nonces Differ:  true (Strict compliance: Never reuse nonce with same key)

[STEP 4] Performing Decryption & Verification of Valid Payload...
  [+] Decrypted Text: 'RabTech-Internship: Confidential Cryptographic Payload - Task 05'
  [+] Verification:   decrypted_plaintext == original_plaintext -> true
  [PASS] AES-256-GCM Round-trip Succeeded.

[STEP 5] Demonstrating Integrity Failure on Tampered Ciphertext...
  [!] Injected bit-flip: byte 0 changed from 0xfb to 0x4
  [*] Attempting decryption of tampered ciphertext...
  [PASS] Tamper safely detected! Node crypto threw: "Unsupported state or unable to authenticate data"
  [PASS] Tampered ciphertext was safely rejected without leaking plaintext.

[STEP 6] Demonstrating Authenticity Failure on Tampered Associated Data...
  [*] Attempting decryption with tampered AAD: 'context=rabtech-node-demo;user_id=99999'...
  [PASS] AAD tampering caught! Node crypto threw: "Unsupported state or unable to authenticate data"
  [PASS] Associated Data integrity enforced.

================================================================================
ALL AES-256-GCM TEST ASSERTIONS PASSED SUCCESSFULLY (NODE.JS)
================================================================================
```

### 3.2 Node.js RSA-2048 Digital Signature Verification (`node node/rsa_signature_demo.js`)
```
================================================================================
RABTECH TASK 05: RSA 2048-BIT SIGNATURE DEMONSTRATION (NODE.JS)
================================================================================

[STEP 1] Generating RSA 2048-bit Key Pair (e = 65537)...
  [+] Modulus Size:        2048 bits
  [+] Public Exponent (e): 65537
  [PASS] RSA-2048 Key Pair Generated.

[STEP 1b] Public Key Representation (Safe to distribute / commit):
  -----BEGIN PUBLIC KEY-----
  MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApBe5pWb0lUzNB+sdE3Gh ... [TRUNCATED 451 BYTES PEM]
  -----END PUBLIC KEY-----
  [NOTE] Private key retained purely in memory and NEVER committed to disk/Git.

[STEP 2] Preparing Test Message to Sign...
  [+] Message Content: 'RabTech-Task-05-Authorization: Rushikesh Nirmal approved financial transaction ID #83921'
  [+] Message Length:  88 bytes

[STEP 3] Signing Message with Private Key using RSA-PSS + SHA-256...
  [+] Signature Length: 256 bytes (2048 bits)
  [+] Signature Hex:    296a74b15249b3bc31dfd702043f7aa2...[TRUNCATED 256 BYTES]
  [PASS] Digital Signature Generated Successfully.

[STEP 3b] Demonstrating RSA-PSS Probabilistic Salt (Re-signing same message)...
  [+] Second Signature: 248119777dc42d6b83dc8c1635e531dc...
  [+] Signatures Differ: true (RSA-PSS random salt prevents correlation)

[STEP 4] Verifying Digital Signature with Public Key...
  [+] Verification Result: true
  [PASS] Authentic Signature Verified: Integrity and non-repudiation confirmed.

[STEP 5] Modifying Message and Testing Tamper Detection...
  [!] Adversary Tampered Message: 'RabTech-Task-05-Authorization: Rushikesh Nirmal approved financial transaction ID #99999'
  [*] Verification result on tampered message: false
  [PASS] Tampered message correctly rejected (Signature mismatch detected).

[STEP 6] Testing Corrupted Signature Detection...
  [*] Verification result on corrupted signature: false
  [PASS] Corrupted signature safely rejected.

================================================================================
ALL RSA 2048-BIT SIGNATURE TEST ASSERTIONS PASSED SUCCESSFULLY (NODE.JS)
================================================================================
```

### 3.3 Node.js bcrypt Password Hashing Verification (`node node/bcrypt_password_demo.js`)
```
================================================================================
RABTECH TASK 05: BCRYPT PASSWORD HASHING DEMONSTRATION (NODE.JS)
================================================================================

[STEP 1] Hashing Demo Password with bcrypt (Work Factor = 12)...
  [NOTE] Plaintext password is never logged or exposed in unhashed form.
  [+] Password Length:   31 characters
  [+] Work Factor (Cost): 12 (2^12 = 4096 iterations)
  [+] Hashing Duration:   432.59 ms
  [+] Generated Hash:     $2b$12$LMJMi/N7o2QCcGzIu/wPm.6h1k9Tvm8TL9wO/ZhSAEI5rGfelrsPi
  [PASS] Password Hash Generated.

[STEP 2] Dissecting bcrypt Modular Crypt Format Anatomy:
  [+] Prefix         : $2b$ (bcrypt identifier)
  [+] Work Factor    : 12 (2^12 = 4,096 rounds)
  [+] Salt           : LMJMi/N7o2QCcGzIu/wPm. (128-bit base64-encoded salt)
  [+] Hash Checksum  : 6h1k9Tvm8TL9wO/ZhSAEI5rGfelrsPi (Blowfish cipher output)

[STEP 3] Demonstrating Automatic Salt Uniqueness:
  [*] Hashing identical password a second time...
  [+] First Hash:  $2b$12$LMJMi/N7o2QCcGzIu/wPm.6h1k9Tvm8TL9wO/ZhSAEI5rGfelrsPi
  [+] Second Hash: $2b$12$tXJSYA3ZVGVwjrCtTHsz3udCjFqD2wC8I/S/3iPIeeGJ138teFIW6
  [+] Hashes Differ: true (Unique salt generated per invocation)
  [PASS] Salt Uniqueness Confirmed: Eliminates rainbow tables & duplicate collisions.

[STEP 4] Verifying Legitimate Password...
  [+] Verification Time:   426.37 ms
  [+] Verification Result: true
  [PASS] Legitimate Password Verified Successfully.

[STEP 5] Testing Rejection of Incorrect Password...
  [*] Attempting verification with incorrect candidate...
  [+] Verification Result: false
  [PASS] Incorrect Password Correctly Rejected (Constant-Time Safe Comparison).

[STEP 6] Calibrating Work Factor (Production Benchmarks):
  [+] Cost  8 (2^8 =   256 rounds):   27.42 ms
  [+] Cost 10 (2^10 =  1024 rounds):  106.49 ms
  [+] Cost 12 (2^12 =  4096 rounds):  434.16 ms
  [INFO] Recommended Production Baseline: Cost 12 (target 250-500ms latency budget).

================================================================================
ALL BCRYPT PASSWORD HASHING TEST ASSERTIONS PASSED SUCCESSFULLY (NODE.JS)
================================================================================
```
