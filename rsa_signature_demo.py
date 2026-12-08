#!/usr/bin/env python3
"""
===============================================================================
RABTECH ACADEMY INTERNSHIP — TASK 05: CRYPTOGRAPHY, KEY MANAGEMENT & SECURE AUTH
Component: RSA 2048-Bit Key Generation & Digital Signature Verification Demo
Language: Python 3.12 (using standard `cryptography` library)
===============================================================================

SECURITY DESIGN EXPLANATIONS:
-----------------------------
1. WHY RSA 2048-BIT KEY SIZE:
   - RSA's cryptographic security relies on the hardness of integer factorization
     (the RSA Problem) over the product of two large prime numbers (n = p * q).
   - Key lengths below 2048 bits (e.g., 512-bit or 1024-bit) are vulnerable to
     Number Field Sieve (GNFS) factorization attacks using distributed computing.
   - NIST SP 800-57, BSI, and ANSSI mandate a minimum key size of 2048 bits for
     acceptable security through 2030, offering roughly 112 bits of symmetric-equivalent
     security.

2. WHY RSA-PSS WITH SHA-256 IS USED INSTEAD OF LEGACY PKCS#1 v1.5:
   - RSA-PSS (Probabilistic Signature Scheme, RFC 8017 / PKCS#1 v2.1) provides a
     formal, provable reduction to the hardness of the RSA problem in the random
     oracle model.
   - Legacy PKCS#1 v1.5 deterministic padding has known vulnerabilities, including
     Bleichenbacher's signature forgery attack and fault injection exploits.
   - RSA-PSS injects a cryptographic random salt during signing, ensuring that
     signing the exact same message twice generates distinct, non-deterministic
     signatures, preventing signature leakage and replay correlation.
   - SHA-256 provides a collision-resistant 256-bit cryptographic digest.

3. PRIVATE KEY PROTECTION & STORAGE RULES:
   - PRIVATE KEYS MUST NEVER BE HARDCODED OR COMMITTED TO VERSION CONTROL.
   - Private key material must remain strictly protected in memory, encrypted
     at rest (e.g., PKCS#8 with PBKDF2/AES-256), or delegated to Hardware Security
     Modules (HSMs) or Cloud KMS systems (AWS KMS, GCP Cloud KMS, Azure Key Vault).
===============================================================================
"""

import sys
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature


def generate_rsa_keypair(key_size: int = 2048) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """
    Generates a cryptographically secure RSA key pair.
    
    Args:
        key_size: Bit length of the RSA modulus (default: 2048 bits).
        
    Returns:
        tuple (private_key, public_key)
    """
    if key_size < 2048:
        raise ValueError("Security violation: RSA key size must be at least 2048 bits.")

    # public_exponent=65537 (Fermat F4) is the industry standard offering
    # resistance to small exponent attacks while allowing efficient verification.
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )
    public_key = private_key.public_key()
    return private_key, public_key


def sign_message(private_key: rsa.RSAPrivateKey, message: bytes) -> bytes:
    """
    Signs a message using the RSA private key with modern RSA-PSS padding and SHA-256.
    
    Args:
        private_key: The RSA private key.
        message: Raw message bytes to sign.
        
    Returns:
        Digital signature bytes (256 bytes for 2048-bit RSA).
    """
    signature = private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return signature


def verify_signature(public_key: rsa.RSAPublicKey, message: bytes, signature: bytes) -> bool:
    """
    Verifies a digital signature against the original message using the RSA public key.
    
    Args:
        public_key: The corresponding RSA public key.
        message: The message bytes to verify.
        signature: The digital signature bytes.
        
    Returns:
        True if the signature is valid.
        
    Raises:
        InvalidSignature: If the signature is invalid or message was modified.
    """
    public_key.verify(
        signature,
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return True


def main():
    print("=" * 80)
    print("RABTECH TASK 05: RSA 2048-BIT DIGITAL SIGNATURE DEMONSTRATION")
    print("=" * 80)

    # 1. Generate RSA 2048-bit Key Pair
    print("\n[STEP 1] Generating RSA 2048-bit Key Pair (e = 65537)...")
    private_key, public_key = generate_rsa_keypair(key_size=2048)
    
    modulus_bits = private_key.key_size
    print(f"  [+] Modulus Size:         {modulus_bits} bits")
    print(f"  [+] Public Exponent (e):  {public_key.public_numbers().e}")
    assert modulus_bits == 2048, "CRITICAL: Key size must be exactly 2048 bits!"
    print("  [PASS] RSA-2048 Key Pair Generated.")

    # Export Public Key in PEM format for display
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    print("\n[STEP 1b] Public Key Representation (Safe to distribute / commit):")
    public_pem_lines = public_pem.strip().split("\n")
    print(f"  {public_pem_lines[0]}")
    print(f"  {public_pem_lines[1]} ... [TRUNCATED {len(public_pem)} BYTES PEM]")
    print(f"  {public_pem_lines[-1]}")
    print("  [NOTE] Private key is retained purely in memory and NEVER committed to disk/Git.")

    # 2. Define Test Message
    original_message = b"RabTech-Task-05-Authorization: Rushikesh Nirmal approved financial transaction ID #83921"
    print("\n[STEP 2] Preparing Test Message to Sign...")
    print(f"  [+] Message Content: '{original_message.decode('utf-8')}'")
    print(f"  [+] Message Length:  {len(original_message)} bytes")

    # 3. Sign the Test Message Using Private Key
    print("\n[STEP 3] Signing Message with Private Key using RSA-PSS + SHA-256 + MGF1...")
    signature = sign_message(private_key, original_message)
    print(f"  [+] Signature Length: {len(signature)} bytes ({len(signature) * 8} bits)")
    print(f"  [+] Signature Hex:    {signature.hex()[:32]}...[TRUNCATED {len(signature)} BYTES]")
    print("  [PASS] Digital Signature Generated Successfully.")

    # Demonstrate PSS Non-Determinism (Probabilistic Salt)
    print("\n[STEP 3b] Demonstrating RSA-PSS Probabilistic Salt (Re-signing same message)...")
    signature_second = sign_message(private_key, original_message)
    print(f"  [+] Second Signature: {signature_second.hex()[:32]}...")
    print(f"  [+] Signatures Differ: {signature != signature_second} (RSA-PSS random salt prevents correlation)")

    # 4. Verify Signature with Public Key
    print("\n[STEP 4] Verifying Digital Signature with Public Key...")
    try:
        is_valid = verify_signature(public_key, original_message, signature)
        print(f"  [+] Verification Result: {is_valid}")
        print("  [PASS] Authentic Signature Verified: Message integrity and non-repudiation confirmed.")
    except InvalidSignature:
        print("  [FAIL] Authentic signature unexpectedly failed verification!")
        sys.exit(1)

    # 5. Modify Message and Demonstrate Verification Failure
    print("\n[STEP 5] Modifying Message and Testing Tamper Detection...")
    # Adversary tampers with transaction ID: 83921 -> 99999
    tampered_message = b"RabTech-Task-05-Authorization: Rushikesh Nirmal approved financial transaction ID #99999"
    print(f"  [!] Adversary Tampered Message: '{tampered_message.decode('utf-8')}'")

    try:
        print("  [*] Attempting verification of tampered message against original signature...")
        verify_signature(public_key, tampered_message, signature)
        print("  [FAIL] Security error: Tampered message passed signature verification!")
        sys.exit(1)
    except InvalidSignature:
        print("  [PASS] Verification failed with cryptography.exceptions.InvalidSignature!")
        print("  [PASS] Tampered message detected: Signature does NOT match altered content.")

    # 6. Test Tampered Signature Detection
    print("\n[STEP 6] Testing Corrupted Signature Detection...")
    corrupted_sig = bytearray(signature)
    corrupted_sig[10] ^= 0xAA  # Corrupt a byte in the signature
    try:
        print("  [*] Attempting verification with corrupted signature bytes...")
        verify_signature(public_key, original_message, bytes(corrupted_sig))
        print("  [FAIL] Security error: Corrupted signature passed verification!")
        sys.exit(1)
    except InvalidSignature:
        print("  [PASS] Corrupted signature safely rejected.")

    print("\n" + "=" * 80)
    print("ALL RSA 2048-BIT SIGNATURE TEST ASSERTIONS PASSED SUCCESSFULLY")
    print("=" * 80)


if __name__ == "__main__":
    main()
