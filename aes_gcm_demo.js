/**
 * ===============================================================================
 * RABTECH ACADEMY INTERNSHIP — TASK 05: CRYPTOGRAPHY, KEY MANAGEMENT & SECURE AUTH
 * Component: AES-256-GCM Authenticated Encryption & Decryption Demonstration
 * Language: Node.js (v24.x using native `crypto` module)
 * ===============================================================================
 *
 * SECURITY DESIGN EXPLANATIONS:
 * -----------------------------
 * 1. WHY AES-256 IS USED:
 *    - 256-bit key space provides 2^256 states, mitigating both classical brute-force
 *      and quantum Grover search algorithms (which retain 128-bit quantum security).
 *    - Approved for top-secret classification and enterprise financial transactions.
 *
 * 2. WHY GCM (GALOIS/COUNTER MODE) IS USED:
 *    - Combines CTR mode encryption with Galois field authentication (GHASH).
 *    - Yields an Authenticated Encryption with Associated Data (AEAD) scheme that
 *      guarantees both confidentiality and integrity in a single pass.
 *    - Eliminates padding oracle vulnerabilities (e.g. POODLE) present in CBC mode.
 *
 * 3. WHY THE INITIALIZATION VECTOR (IV / NONCE) MUST BE UNIQUE:
 *    - If an IV is ever reused under the same key in GCM, keystreams collide and
 *      the GHASH authentication key (H) can be mathematically recovered (Joux attack).
 *    - Fresh, cryptographically secure 12-byte (96-bit) IV is generated per operation.
 *
 * 4. WHY AUTHENTICATION IS IMPORTANT:
 *    - Cryptographic tag prevents undetected modification, truncation, or bit-flipping
 *      by network adversaries. Decryption fails closed if authentication fails.
 * ===============================================================================
 */

const crypto = require("crypto");
const assert = require("assert");

/**
 * Generates a cryptographically secure 256-bit (32-byte) AES key.
 * @returns {Buffer} 32-byte symmetric key.
 */
function generateAes256Key() {
  return crypto.randomBytes(32);
}

/**
 * Encrypts plaintext using AES-256-GCM with a fresh random 12-byte IV.
 * @param {Buffer} key - 32-byte key.
 * @param {Buffer|string} plaintext - Plaintext data.
 * @param {Buffer|string} associatedData - Optional unencrypted authenticated data.
 * @returns {{ iv: Buffer, ciphertext: Buffer, tag: Buffer }}
 */
function encryptAesGcm(key, plaintext, associatedData = "") {
  if (key.length !== 32) {
    throw new Error("Key must be 32 bytes (256 bits).");
  }

  // Generate fresh, cryptographically secure 96-bit (12-byte) IV for EVERY encryption
  const iv = crypto.randomBytes(12);

  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

  if (associatedData) {
    cipher.setAAD(Buffer.from(associatedData));
  }

  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(plaintext)),
    cipher.final(),
  ]);

  // Retrieve 16-byte (128-bit) authentication tag
  const tag = cipher.getAuthTag();

  return { iv, ciphertext, tag };
}

/**
 * Decrypts and authenticates AES-256-GCM payload.
 * @param {Buffer} key - 32-byte key.
 * @param {Buffer} iv - 12-byte nonce.
 * @param {Buffer} ciphertext - Ciphertext buffer.
 * @param {Buffer} tag - 16-byte authentication tag.
 * @param {Buffer|string} associatedData - Associated data matching encryption.
 * @returns {Buffer} Decrypted plaintext buffer.
 */
function decryptAesGcm(key, iv, ciphertext, tag, associatedData = "") {
  if (key.length !== 32) {
    throw new Error("Key must be 32 bytes (256 bits).");
  }
  if (iv.length !== 12) {
    throw new Error("IV must be 12 bytes (96 bits).");
  }
  if (tag.length !== 16) {
    throw new Error("Tag must be 16 bytes (128 bits).");
  }

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);

  if (associatedData) {
    decipher.setAAD(Buffer.from(associatedData));
  }

  // Set the expected authentication tag before final()
  decipher.setAuthTag(tag);

  const decrypted = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(), // Throws error if tag does not match
  ]);

  return decrypted;
}

function main() {
  console.log("=".repeat(80));
  console.log("RABTECH TASK 05: AES-256-GCM DEMONSTRATION (NODE.JS)");
  console.log("=".repeat(80));

  // 1. Generate 256-bit Key
  console.log("\n[STEP 1] Generating Cryptographically Secure 256-bit AES Key...");
  const key = generateAes256Key();
  console.log(`  [+] Key Generated: ${key.toString("hex").slice(0, 16)}...[REDACTED 256-bit KEY]`);
  console.log(`  [+] Key Length:    ${key.length} bytes (${key.length * 8} bits)`);

  // 2. Prepare Payload & AAD
  const originalPlaintext = "RabTech-Internship: Confidential Cryptographic Payload - Task 05";
  const associatedData = "context=rabtech-node-demo;user_id=88312";
  console.log("\n[STEP 2] Preparing Test Payload...");
  console.log(`  [+] Plaintext:       '${originalPlaintext}'`);
  console.log(`  [+] Plaintext Len:   ${Buffer.byteLength(originalPlaintext)} bytes`);
  console.log(`  [+] Associated Data: '${associatedData}' (Authenticated, not encrypted)`);

  // 3. Encrypt Plaintext
  console.log("\n[STEP 3] Performing AES-256-GCM Encryption with Fresh Random IV...");
  const { iv: iv1, ciphertext: cipher1, tag: tag1 } = encryptAesGcm(key, originalPlaintext, associatedData);
  console.log(`  [+] Generated IV:   ${iv1.toString("hex")} (${iv1.length} bytes / ${iv1.length * 8} bits)`);
  console.log(`  [+] Ciphertext:     ${cipher1.toString("hex")} (${cipher1.length} bytes)`);
  console.log(`  [+] Auth Tag:       ${tag1.toString("hex")} (${tag1.length} bytes / ${tag1.length * 8} bits)`);

  // Demonstrate IV Uniqueness
  console.log("\n[STEP 3b] Demonstrating Nonce Uniqueness (Re-encrypting same payload)...");
  const { iv: iv2 } = encryptAesGcm(key, originalPlaintext, associatedData);
  console.log(`  [+] Second IV:      ${iv2.toString("hex")}`);
  const ivsUnique = !iv1.equals(iv2);
  console.log(`  [+] Nonces Differ:  ${ivsUnique} (Strict compliance: Never reuse nonce with same key)`);
  assert(ivsUnique, "CRITICAL ERROR: Duplicate nonce generated!");

  // 4. Decrypt Valid Ciphertext
  console.log("\n[STEP 4] Performing Decryption & Verification of Valid Payload...");
  try {
    const decryptedBuf = decryptAesGcm(key, iv1, cipher1, tag1, associatedData);
    const decryptedText = decryptedBuf.toString("utf-8");
    console.log(`  [+] Decrypted Text: '${decryptedText}'`);
    const isIdentical = decryptedText === originalPlaintext;
    console.log(`  [+] Verification:   decrypted_plaintext == original_plaintext -> ${isIdentical}`);
    assert(isIdentical, "CRITICAL ERROR: Decrypted text does not match original!");
    console.log("  [PASS] AES-256-GCM Round-trip Succeeded.");
  } catch (err) {
    console.error(`  [FAIL] Decryption unexpectedly failed: ${err.message}`);
    process.exit(1);
  }

  // 5. Tamper Detection on Ciphertext
  console.log("\n[STEP 5] Demonstrating Integrity Failure on Tampered Ciphertext...");
  const tamperedCipher = Buffer.from(cipher1);
  tamperedCipher[0] ^= 0xff; // Flip first byte
  console.log(`  [!] Injected bit-flip: byte 0 changed from 0x${cipher1[0].toString(16)} to 0x${tamperedCipher[0].toString(16)}`);

  try {
    console.log("  [*] Attempting decryption of tampered ciphertext...");
    decryptAesGcm(key, iv1, tamperedCipher, tag1, associatedData);
    console.error("  [FAIL] Decryption should have thrown an error on tampered ciphertext!");
    process.exit(1);
  } catch (err) {
    console.log(`  [PASS] Tamper safely detected! Node crypto threw: "${err.message}"`);
    console.log("  [PASS] Tampered ciphertext was safely rejected without leaking plaintext.");
  }

  // 6. Tamper Detection on Associated Data
  console.log("\n[STEP 6] Demonstrating Authenticity Failure on Tampered Associated Data...");
  const tamperedAAD = "context=rabtech-node-demo;user_id=99999";
  try {
    console.log(`  [*] Attempting decryption with tampered AAD: '${tamperedAAD}'...`);
    decryptAesGcm(key, iv1, cipher1, tag1, tamperedAAD);
    console.error("  [FAIL] Decryption should have failed on modified associated data!");
    process.exit(1);
  } catch (err) {
    console.log(`  [PASS] AAD tampering caught! Node crypto threw: "${err.message}"`);
    console.log("  [PASS] Associated Data integrity enforced.");
  }

  console.log("\n" + "=".repeat(80));
  console.log("ALL AES-256-GCM TEST ASSERTIONS PASSED SUCCESSFULLY (NODE.JS)");
  console.log("=".repeat(80));
}

main();
