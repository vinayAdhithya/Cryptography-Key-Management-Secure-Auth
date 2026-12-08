#!/usr/bin/env python3
"""
===============================================================================
RABTECH ACADEMY INTERNSHIP — TASK 05: CRYPTOGRAPHY, KEY MANAGEMENT & SECURE AUTH
Component: bcrypt Secure Password Hashing & Verification Demonstration
Language: Python 3.12 (using standard `bcrypt` library)
===============================================================================

SECURITY DESIGN EXPLANATIONS:
-----------------------------
1. WHY BCRYPT IS DESIGNED FOR PASSWORDS (VS FAST HASHES):
   - Fast general-purpose cryptographic hash functions (MD5, SHA-1, SHA-256, SHA-3)
     were engineered for high-throughput integrity verification (e.g., verifying
     gigabyte ISO files or git commits at gigabytes/sec).
   - Because they are fast, an attacker possessing a dumped database of SHA-256
     hashes can leverage consumer GPUs or custom ASICs to compute billions of
     hashes per second, cracking short/medium passwords in seconds.
   - bcrypt (designed by Niels Provos and David Mazières in 1999) is based on the
     Eksblowfish (Expensive Key Schedule Blowfish) algorithm. It is deliberately
     computationally intensive and memory-hard, forcing an attacker to perform
     thousands of iterations per password candidate, rendering GPU/ASIC parallel
     attacks economically and computationally prohibitive.

2. CRYPTOGRAPHIC SALT HANDLING:
   - bcrypt automatically generates a 128-bit (16-byte) cryptographically secure
     random salt for each password hash.
   - The salt ensures that two users with identical passwords (e.g., "Password123!")
     will have completely distinct hashes in the database.
   - Salt eliminates precomputed dictionary attacks and rainbow table lookups.
   - The salt is automatically encoded into the resulting hash string, so the
     application never needs a separate column or manual salt management.

3. WORK FACTOR (COST) CALIBRATION:
   - bcrypt uses an exponential work factor: 2^(cost) iterations.
   - Cost 10 = 1,024 rounds (~50ms)
   - Cost 12 = 4,096 rounds (~250ms - 400ms) [Industry Recommended Default]
   - Cost 14 = 16,384 rounds (~1.5s - 2.0s) [High-security / batch systems]
   - Calibration Rule: Cost should be set so that computing one hash takes
     between 250ms and 500ms on production authentication servers, balancing
     defensive resistance against brute force while avoiding denial of service (DoS).

4. TIMING-ATTACK RESISTANT VERIFICATION:
   - Naive string comparisons (`hash == input`) terminate at the first differing
     byte, leaking timing information that allows an adversary to deduce characters.
   - `bcrypt.checkpw()` utilizes constant-time comparison algorithms to ensure
     identical execution duration regardless of where differences occur.
===============================================================================
"""

import time
import sys
import bcrypt


def hash_password(password: str, work_factor: int = 12) -> bytes:
    """
    Hashes a password using bcrypt with automatic cryptographic salting
    and a configurable work factor (cost).

    Args:
        password: The plaintext password string.
        work_factor: Logarithmic cost factor (2^work_factor iterations). Default: 12.

    Returns:
        Salted bcrypt hash in Modular Crypt Format (bytes).
    """
    if not isinstance(password, str) or len(password) == 0:
        raise ValueError("Password must be a non-empty string.")
    if work_factor < 4 or work_factor > 31:
        raise ValueError("bcrypt work factor must be between 4 and 31.")

    # Convert password string to UTF-8 bytes
    password_bytes = password.encode("utf-8")

    # bcrypt enforces a 72-byte max length due to Blowfish block size
    if len(password_bytes) > 72:
        print("  [WARN] Password exceeds 72 bytes; bcrypt truncates beyond 72 bytes.")

    # Generate a cryptographically secure random salt with the specified cost
    salt = bcrypt.gensalt(rounds=work_factor)

    # Hash the password with the generated salt
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed


def verify_password(password: str, stored_hash: bytes) -> bool:
    """
    Verifies a candidate password against a stored bcrypt hash using
    constant-time comparison.

    Args:
        password: The candidate password string to verify.
        stored_hash: The previously generated bcrypt hash bytes.

    Returns:
        True if password matches the hash, False otherwise.
    """
    password_bytes = password.encode("utf-8")
    # bcrypt.checkpw automatically extracts the salt and work factor from stored_hash,
    # re-computes the Eksblowfish hash, and performs a constant-time comparison.
    return bcrypt.checkpw(password_bytes, stored_hash)


def dissect_bcrypt_hash(hash_bytes: bytes) -> dict:
    """
    Parses and explains the Modular Crypt Format structure of a bcrypt hash:
    Format: $[prefix]$[cost]$[22 characters of base64 salt][31 characters of base64 hash]
    """
    hash_str = hash_bytes.decode("utf-8")
    parts = hash_str.split("$")
    if len(parts) < 4:
        return {"error": "Invalid modular crypt format"}

    prefix = parts[1]       # e.g., '2b' (modern standard bcrypt identifier)
    cost = parts[2]         # e.g., '12' (2^12 = 4096 rounds)
    salt_and_hash = parts[3]
    salt = salt_and_hash[:22]  # First 22 chars (128 bits base64 encoded)
    checksum = salt_and_hash[22:]  # Remaining 31 chars (184 bits base64 encoded)

    return {
        "full_hash": hash_str,
        "prefix": f"${prefix}$ (bcrypt identifier)",
        "work_factor": f"{cost} (2^{cost} = {2**int(cost):,} iterations)",
        "salt": f"{salt} (128-bit encoded salt)",
        "hash_checksum": f"{checksum} (Blowfish cipher output)"
    }


def main():
    print("=" * 80)
    print("RABTECH TASK 05: BCRYPT SECURE PASSWORD HASHING DEMONSTRATION")
    print("=" * 80)

    demo_password = "CorrectHorseBatteryStaple!#2026"
    work_factor = 12

    # 1. Benchmark & Hash Demo Password
    print(f"\n[STEP 1] Hashing Demo Password with bcrypt (Work Factor = {work_factor})...")
    print("  [NOTE] Plaintext password is never printed in full or stored in plain form.")
    print(f"  [+] Password Length:     {len(demo_password)} characters")
    print(f"  [+] Work Factor (Cost):   {work_factor} (2^{work_factor} = {2**work_factor} iterations)")

    start_time = time.perf_counter()
    stored_hash = hash_password(demo_password, work_factor=work_factor)
    elapsed_ms = (time.perf_counter() - start_time) * 1000

    print(f"  [+] Hashing Duration:     {elapsed_ms:.2f} ms")
    print(f"  [+] Generated Hash:       {stored_hash.decode('utf-8')}")
    print("  [PASS] Password Hash Generated.")

    # 2. Dissect Modular Crypt Format
    print("\n[STEP 2] Dissecting bcrypt Modular Crypt Format Anatomy:")
    dissection = dissect_bcrypt_hash(stored_hash)
    for k, v in dissection.items():
        if k != "full_hash":
            print(f"  [+] {k.replace('_', ' ').title():<15}: {v}")

    # 3. Demonstrate Salting Uniqueness
    print("\n[STEP 3] Demonstrating Automatic Salt Uniqueness:")
    print("  [*] Hashing the exact same password a second time...")
    second_hash = hash_password(demo_password, work_factor=work_factor)
    print(f"  [+] First Hash:  {stored_hash.decode('utf-8')}")
    print(f"  [+] Second Hash: {second_hash.decode('utf-8')}")
    hashes_differ = (stored_hash != second_hash)
    print(f"  [+] Hashes Differ: {hashes_differ} (Unique salt generated per invocation)")
    assert hashes_differ, "CRITICAL ERROR: Identical salt was generated!"
    print("  [PASS] Salt Uniqueness Confirmed: Eliminates rainbow tables & duplicate collisions.")

    # 4. Verify Correct Password
    print("\n[STEP 4] Verifying Legitimate Password...")
    test_start = time.perf_counter()
    is_valid = verify_password(demo_password, stored_hash)
    verify_elapsed_ms = (time.perf_counter() - test_start) * 1000
    print(f"  [+] Verification Time:   {verify_elapsed_ms:.2f} ms")
    print(f"  [+] Verification Result: {is_valid}")
    assert is_valid is True, "CRITICAL ERROR: Legitimate password failed verification!"
    print("  [PASS] Legitimate Password Verified Successfully.")

    # 5. Verify Rejection of Wrong Password
    print("\n[STEP 5] Testing Rejection of Incorrect Password...")
    wrong_password = "WrongPasswordAttempt!#2026"
    print(f"  [*] Attempting verification with incorrect candidate...")
    is_wrong_valid = verify_password(wrong_password, stored_hash)
    print(f"  [+] Verification Result: {is_wrong_valid}")
    assert is_wrong_valid is False, "CRITICAL ERROR: Wrong password was accepted!"
    print("  [PASS] Incorrect Password Correctly Rejected (Constant-Time Safe Comparison).")

    # 6. Work Factor Cost Comparison
    print("\n[STEP 6] Calibrating Work Factor (Production Benchmarks):")
    for cost in [8, 10, 12]:
        t0 = time.perf_counter()
        hash_password("BenchmarkTestPass123", work_factor=cost)
        dt_ms = (time.perf_counter() - t0) * 1000
        print(f"  [+] Cost {cost:2d} (2^{cost:2d} = {2**cost:5d} rounds): {dt_ms:7.2f} ms")
    print("  [INFO] Recommended Production Baseline: Cost 12 (target 250-500ms latency budget).")

    print("\n" + "=" * 80)
    print("ALL BCRYPT PASSWORD HASHING TEST ASSERTIONS PASSED SUCCESSFULLY")
    print("=" * 80)


if __name__ == "__main__":
    main()
