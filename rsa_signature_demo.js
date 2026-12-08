/**
 * ===============================================================================
 * RABTECH ACADEMY INTERNSHIP — TASK 05: CRYPTOGRAPHY, KEY MANAGEMENT & SECURE AUTH
 * Component: RSA 2048-Bit Key Generation & Digital Signature Verification Demo
 * Language: Node.js (v24.x using native `crypto` module)
 * ===============================================================================
 *
 * SECURITY DESIGN EXPLANATIONS:
 * -----------------------------
 * 1. WHY RSA 2048-BIT MODULUS:
 *    - RSA security is grounded in the difficulty of factoring the product of two
 *      large primes (n = p * q).
 *    - NIST and BSI standards require at least 2048 bits for cryptographic signatures
 *      to resist General Number Field Sieve (GNFS) attacks through 2030+.
 *
 * 2. WHY RSA-PSS (PROBABILISTIC SIGNATURE SCHEME) WITH SHA-256:
 *    - Superior to deterministic PKCS#1 v1.5 padding, providing provable security
 *      reductions to the RSA problem.
 *    - Incorporates a randomized salt in every signature operation, ensuring
 *      that signing the same payload twice produces completely distinct outputs.
 *    - Eliminates padding oracle and Bleichenbacher fault injection vulnerabilities.
 *
 * 3. PRIVATE KEY PROTECTION:
 *    - Private keys must never be committed to source repositories or hardcoded.
 *    - Demonstrations keep the private key in-memory only.
 * ===============================================================================
 */

const crypto = require("crypto");
const assert = require("assert");

/**
 * Generates an RSA 2048-bit key pair.
 * @returns {{ publicKey: string, privateKey: string }} Key pair in PEM format.
 */
function generateRsaKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicExponent: 65537,
    publicKeyEncoding: {
      type: "spki",
      format: "pem",
    },
    privateKeyEncoding: {
      type: "pkcs8",
      format: "pem",
    },
  });

  return { publicKey, privateKey };
}

/**
 * Signs a message with RSA-PSS and SHA-256 using the private key.
 * @param {string} privateKeyPem - Private key in PEM format.
 * @param {Buffer|string} message - Message to sign.
 * @returns {Buffer} Digital signature buffer.
 */
function signMessage(privateKeyPem, message) {
  const signer = crypto.createSign("sha256");
  signer.update(Buffer.from(message));
  signer.end();

  const signature = signer.sign({
    key: privateKeyPem,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST, // 32 bytes salt for SHA-256
  });

  return signature;
}

/**
 * Verifies an RSA-PSS digital signature against a message using the public key.
 * @param {string} publicKeyPem - Public key in PEM format.
 * @param {Buffer|string} message - Message buffer or string.
 * @param {Buffer} signature - Digital signature buffer.
 * @returns {boolean} True if signature is valid, false otherwise.
 */
function verifySignature(publicKeyPem, message, signature) {
  const verifier = crypto.createVerify("sha256");
  verifier.update(Buffer.from(message));
  verifier.end();

  return verifier.verify(
    {
      key: publicKeyPem,
      padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
    },
    signature
  );
}

function main() {
  console.log("=".repeat(80));
  console.log("RABTECH TASK 05: RSA 2048-BIT SIGNATURE DEMONSTRATION (NODE.JS)");
  console.log("=".repeat(80));

  // 1. Generate RSA 2048-bit Key Pair
  console.log("\n[STEP 1] Generating RSA 2048-bit Key Pair (e = 65537)...");
  const { publicKey, privateKey } = generateRsaKeyPair();

  // Inspect modulus length using KeyObject
  const pubObj = crypto.createPublicKey(publicKey);
  const keyDetails = pubObj.asymmetricKeyDetails;
  console.log(`  [+] Modulus Size:        ${keyDetails.modulusLength} bits`);
  console.log(`  [+] Public Exponent (e): ${keyDetails.publicExponent}`);
  assert.strictEqual(keyDetails.modulusLength, 2048, "Key size must be 2048 bits!");
  console.log("  [PASS] RSA-2048 Key Pair Generated.");

  // Display Public Key
  console.log("\n[STEP 1b] Public Key Representation (Safe to distribute / commit):");
  const pubLines = publicKey.trim().split("\n");
  console.log(`  ${pubLines[0]}`);
  console.log(`  ${pubLines[1]} ... [TRUNCATED ${publicKey.length} BYTES PEM]`);
  console.log(`  ${pubLines[pubLines.length - 1]}`);
  console.log("  [NOTE] Private key retained purely in memory and NEVER committed to disk/Git.");

  // 2. Prepare Test Message
  const originalMessage = "RabTech-Task-05-Authorization: Rushikesh Nirmal approved financial transaction ID #83921";
  console.log("\n[STEP 2] Preparing Test Message to Sign...");
  console.log(`  [+] Message Content: '${originalMessage}'`);
  console.log(`  [+] Message Length:  ${Buffer.byteLength(originalMessage)} bytes`);

  // 3. Sign Message with RSA-PSS
  console.log("\n[STEP 3] Signing Message with Private Key using RSA-PSS + SHA-256...");
  const signature = signMessage(privateKey, originalMessage);
  console.log(`  [+] Signature Length: ${signature.length} bytes (${signature.length * 8} bits)`);
  console.log(`  [+] Signature Hex:    ${signature.toString("hex").slice(0, 32)}...[TRUNCATED ${signature.length} BYTES]`);
  console.log("  [PASS] Digital Signature Generated Successfully.");

  // Demonstrate PSS Non-Determinism
  console.log("\n[STEP 3b] Demonstrating RSA-PSS Probabilistic Salt (Re-signing same message)...");
  const secondSignature = signMessage(privateKey, originalMessage);
  console.log(`  [+] Second Signature: ${secondSignature.toString("hex").slice(0, 32)}...`);
  const signaturesDiffer = !signature.equals(secondSignature);
  console.log(`  [+] Signatures Differ: ${signaturesDiffer} (RSA-PSS random salt prevents correlation)`);
  assert(signaturesDiffer, "Signatures must differ due to PSS salt!");

  // 4. Verify Signature with Public Key
  console.log("\n[STEP 4] Verifying Digital Signature with Public Key...");
  const isValid = verifySignature(publicKey, originalMessage, signature);
  console.log(`  [+] Verification Result: ${isValid}`);
  assert.strictEqual(isValid, true, "Authentic signature failed verification!");
  console.log("  [PASS] Authentic Signature Verified: Integrity and non-repudiation confirmed.");

  // 5. Modify Message & Demonstrate Verification Failure
  console.log("\n[STEP 5] Modifying Message and Testing Tamper Detection...");
  const tamperedMessage = "RabTech-Task-05-Authorization: Rushikesh Nirmal approved financial transaction ID #99999";
  console.log(`  [!] Adversary Tampered Message: '${tamperedMessage}'`);

  const isTamperedValid = verifySignature(publicKey, tamperedMessage, signature);
  console.log(`  [*] Verification result on tampered message: ${isTamperedValid}`);
  assert.strictEqual(isTamperedValid, false, "Tampered message should have failed verification!");
  console.log("  [PASS] Tampered message correctly rejected (Signature mismatch detected).");

  // 6. Test Corrupted Signature
  console.log("\n[STEP 6] Testing Corrupted Signature Detection...");
  const corruptedSig = Buffer.from(signature);
  corruptedSig[10] ^= 0xaa; // Corrupt a byte
  const isCorruptedValid = verifySignature(publicKey, originalMessage, corruptedSig);
  console.log(`  [*] Verification result on corrupted signature: ${isCorruptedValid}`);
  assert.strictEqual(isCorruptedValid, false, "Corrupted signature should have failed verification!");
  console.log("  [PASS] Corrupted signature safely rejected.");

  console.log("\n" + "=".repeat(80));
  console.log("ALL RSA 2048-BIT SIGNATURE TEST ASSERTIONS PASSED SUCCESSFULLY (NODE.JS)");
  console.log("=".repeat(80));
}

main();
