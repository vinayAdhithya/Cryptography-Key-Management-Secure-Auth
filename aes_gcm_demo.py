#!/usr/bin/env python3
"""
===============================================================================
RABTECH ACADEMY INTERNSHIP — TASK 05: CRYPTOGRAPHY, KEY MANAGEMENT & SECURE AUTH
Component: AES-256-GCM Authenticated Encryption & Decryption Demonstration
Language: Python 3.12 (using standard `cryptography` library)
===============================================================================

SECURITY DESIGN EXPLANATIONS:
-----------------------------
1. WHY AES-256 IS USED:
   - Advanced Encryption Standard (AES) with a 256-bit key provides a theoretical
     security level of 2^256 states, rendering brute-force attacks mathematically
     infeasible against current and anticipated supercomputers.
   - It provides a post-quantum security margin: Grover's algorithm running on a
     fault-tolerant quantum computer could search an N-bit key space in O(sqrt(2^N))
     time. For AES-256, this reduces effective key strength to 128 bits, which
     remains cryptographically unbreakable.

2. WHY GCM (GALOIS/COUNTER MODE) IS USED:
   - GCM is an Authenticated Encryption with Associated Data (AEAD) mode.
   - Traditional symmetric modes (e.g., CBC or CTR without an HMAC) only provide
     confidentiality (hiding data), NOT integrity (preventing modification).
   - In unauthenticated modes, active network adversaries can perform bit-flipping
     attacks or exploit padding oracles (e.g., POODLE, Lucky Thirteen) to recover
     plaintext without ever knowing the key.
   - GCM combines Counter (CTR) mode encryption with Galois Field (GF(2^128))
     multiplication (GHASH) to produce a 128-bit authentication tag simultaneously,
     ensuring both confidentiality and message authenticity in a single, highly
     parallelizable pass (accelerated by hardware AES-NI and CLMUL instructions).

3. WHY THE INITIALIZATION VECTOR (IV / NONCE) MUST BE UNIQUE:
   - GCM requires a 96-bit (12-byte) initialization vector (nonce).
   - CRITICAL VULNERABILITY: If a nonce is ever reused with the same key
     ("nonce reuse"), the keystream is exposed via XOR subtraction of the two
     ciphertexts, and an attacker can mathematically solve the GHASH authentication
     key polynomial (known as Joux's Forbidden Attack). Once the GHASH key is
     recovered, the attacker can forge arbitrary messages and decrypt communications.
   - Therefore, a fresh, cryptographically secure pseudo-random IV must be
     generated via `os.urandom(12)` for EVERY single encryption operation.

4. WHY AUTHENTICATION IS IMPORTANT:
   - Authentication guarantees that the ciphertext has not been modified, truncated,
     spliced, or tampered with in transit by an active attacker.
   - During decryption, if even a single bit of the ciphertext, IV, or authentication
     tag has been altered, the tag verification algorithm immediately rejects the
     payload with an InvalidTag exception BEFORE releasing any decrypted plaintext,
     effectively neutralizing chosen-ciphertext attacks (IND-CCA2 security).
===============================================================================
"""

import os
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


def generate_aes_256_key() -> bytes:
    """
    Generates a cryptographically secure 256-bit (32-byte) symmetric key
    using the operating system's CSPRNG (os.urandom / CryptGenRandom).
    """
    return AESGCM.generate_key(bit_length=256)


def encrypt_aes_gcm(key: bytes, plaintext: bytes, associated_data: bytes = b"") -> tuple[bytes, bytes]:
    """
    Encrypts plaintext using AES-256-GCM with a fresh random 96-bit IV.

    Args:
        key: 32-byte (256-bit) symmetric key.
        plaintext: Bytes to encrypt.
        associated_data: Optional authenticated but unencrypted data (AAD).

    Returns:
        tuple (iv, ciphertext_with_tag):
        - iv: 12-byte cryptographically random nonce.
        - ciphertext_with_tag: Encrypted payload ending with 16-byte GCM auth tag.
    """
    if len(key) != 32:
        raise ValueError("Key must be 32 bytes (256 bits).")

    # Generate a fresh, cryptographically secure 96-bit (12-byte) IV for EVERY call
    iv = os.urandom(12)

    # Initialize AESGCM cipher with the 256-bit key
    aesgcm = AESGCM(key)

    # In python-cryptography, AESGCM.encrypt appends the 16-byte authentication tag
    # to the end of the ciphertext.
    ciphertext_with_tag = aesgcm.encrypt(iv, plaintext, associated_data)

    return iv, ciphertext_with_tag


def decrypt_aes_gcm(key: bytes, iv: bytes, ciphertext_with_tag: bytes, associated_data: bytes = b"") -> bytes:
    """
    Decrypts and verifies an AES-256-GCM ciphertext payload.

    Args:
        key: 32-byte (256-bit) symmetric key.
        iv: 12-byte nonce used during encryption.
        ciphertext_with_tag: Ciphertext containing the appended 16-byte auth tag.
        associated_data: Authenticated associated data that must match encryption.

    Returns:
        decrypted_plaintext: Original plaintext bytes if authentication succeeds.

    Raises:
        InvalidTag: If the ciphertext, IV, tag, or associated data has been tampered with.
    """
    if len(key) != 32:
        raise ValueError("Key must be 32 bytes (256 bits).")

    aesgcm = AESGCM(key)
    # If the tag does not match the GHASH calculation over (AAD + ciphertext),
    # this call raises cryptography.exceptions.InvalidTag and discards plaintext.
    return aesgcm.decrypt(iv, ciphertext_with_tag, associated_data)


def main():
    print("=" * 80)
    print("RABTECH TASK 05: AES-256-GCM AUTHENTICATED ENCRYPTION DEMONSTRATION")
    print("=" * 80)

    # 1. Generate Cryptographically Secure 256-bit Key
    print("\n[STEP 1] Generating Cryptographically Secure 256-bit (32-byte) AES Key...")
    key = generate_aes_256_key()
    print(f"  [+] Key Generated: {key.hex()[:16]}...[REDACTED {len(key)*8}-bit KEY]")
    print(f"  [+] Key Length:    {len(key)} bytes ({len(key) * 8} bits)")

    # 2. Define Test Message & Associated Data
    test_plaintext = b"RabTech-Internship: Confidential Cryptographic Payload - Task 05"
    associated_data = b"context=rabtech-assessment-v1;user_id=10492"
    print("\n[STEP 2] Preparing Test Payload...")
    print(f"  [+] Original Plaintext: '{test_plaintext.decode('utf-8')}'")
    print(f"  [+] Plaintext Length:   {len(test_plaintext)} bytes")
    print(f"  [+] Associated Data:    '{associated_data.decode('utf-8')}' (Authenticated, not encrypted)")

    # 3. Encrypt Plaintext with Fresh IV
    print("\n[STEP 3] Performing AES-256-GCM Encryption with Fresh Random IV...")
    iv_1, ciphertext_1 = encrypt_aes_gcm(key, test_plaintext, associated_data)
    print(f"  [+] Generated IV (Nonce): {iv_1.hex()} ({len(iv_1)} bytes / {len(iv_1)*8} bits)")
    # Extract tag (last 16 bytes) and pure ciphertext for display purposes
    tag_1 = ciphertext_1[-16:]
    pure_cipher_1 = ciphertext_1[:-16]
    print(f"  [+] Ciphertext (Raw):     {pure_cipher_1.hex()} ({len(pure_cipher_1)} bytes)")
    print(f"  [+] Authentication Tag:   {tag_1.hex()} ({len(tag_1)} bytes / {len(tag_1)*8} bits)")
    print(f"  [+] Total Encrypted Blob: {ciphertext_1.hex()} ({len(ciphertext_1)} bytes)")

    # Demonstrate Nonce Uniqueness: Encrypt same message again to prove IV differs
    print("\n[STEP 3b] Demonstrating Nonce Uniqueness (Re-encrypting same payload)...")
    iv_2, ciphertext_2 = encrypt_aes_gcm(key, test_plaintext, associated_data)
    print(f"  [+] Second IV (Nonce):    {iv_2.hex()}")
    print(f"  [+] IVs Are Unique:       {iv_1 != iv_2} (Strict compliance: Never reuse nonce with same key)")

    # 4. Decrypt Valid Ciphertext
    print("\n[STEP 4] Performing Decryption & Verification of Valid Payload...")
    try:
        decrypted_text = decrypt_aes_gcm(key, iv_1, ciphertext_1, associated_data)
        print(f"  [+] Decryption Output: '{decrypted_text.decode('utf-8')}'")
        
        # Verify Round-trip Success
        is_identical = (decrypted_text == test_plaintext)
        print(f"  [+] Verification:       decrypted_plaintext == original_plaintext -> {is_identical}")
        assert is_identical, "CRITICAL ERROR: Decrypted plaintext does not match original!"
        print("  [PASS] AES-256-GCM Round-trip Succeeded.")
    except Exception as e:
        print(f"  [FAIL] Decryption unexpectedly failed: {e}")
        sys.exit(1)

    # 5. Demonstrate Tamper Detection (Active Adversary Simulation)
    print("\n[STEP 5] Demonstrating Integrity & Authenticity Failure on Tampered Ciphertext...")
    # Simulate an attacker flipping the very first byte of the ciphertext
    tampered_bytes = bytearray(ciphertext_1)
    tampered_bytes[0] ^= 0xFF  # Flip all bits in first byte
    tampered_ciphertext = bytes(tampered_bytes)
    print(f"  [!] Adversary injected bit-flip into ciphertext:")
    print(f"      Original Byte 0: {ciphertext_1[0]:02x} -> Tampered Byte 0: {tampered_ciphertext[0]:02x}")

    try:
        print("  [*] Attempting decryption of tampered payload...")
        decrypt_aes_gcm(key, iv_1, tampered_ciphertext, associated_data)
        print("  [FAIL] Decryption should have failed on tampered ciphertext!")
        sys.exit(1)
    except InvalidTag:
        print("  [PASS] Cryptographic library caught InvalidTag exception!")
        print("  [PASS] Tampered ciphertext was safely rejected without leaking plaintext.")

    # 6. Demonstrate Tamper Detection on Associated Data
    print("\n[STEP 6] Demonstrating Authenticity Failure on Tampered Associated Data...")
    tampered_ad = b"context=rabtech-assessment-v1;user_id=99999"  # Modified user_id
    try:
        print(f"  [*] Attempting decryption with tampered AAD: '{tampered_ad.decode('utf-8')}'...")
        decrypt_aes_gcm(key, iv_1, ciphertext_1, tampered_ad)
        print("  [FAIL] Decryption should have failed on modified associated data!")
        sys.exit(1)
    except InvalidTag:
        print("  [PASS] InvalidTag raised for tampered Associated Data (AAD integrity enforced).")

    print("\n" + "=" * 80)
    print("ALL AES-256-GCM TEST ASSERTIONS PASSED SUCCESSFULLY")
    print("=" * 80)


if __name__ == "__main__":
    main()
