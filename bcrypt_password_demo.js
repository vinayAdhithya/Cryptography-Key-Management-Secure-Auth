/**
 * ===============================================================================
 * RABTECH ACADEMY INTERNSHIP — TASK 05: CRYPTOGRAPHY, KEY MANAGEMENT & SECURE AUTH
 * Component: bcrypt Secure Password Hashing & Verification Demonstration
 * Language: Node.js (v24.x using `bcryptjs`)
 * ===============================================================================
 *
 * SECURITY DESIGN EXPLANATIONS:
 * -----------------------------
 * 1. WHY BCRYPT FOR PASSWORDS:
 *    - Engineered by Provos & Mazières based on Eksblowfish (Expensive Key Schedule).
 *    - Designed specifically to be slow and memory-intensive to thwart high-throughput
 *      GPU and ASIC cracking attacks.
 *    - Unlike general-purpose SHA-256 or MD5 hashes (which can be computed at
 *      billions of hashes per second), bcrypt forces configurable latency.
 *
 * 2. CRYPTOGRAPHIC SALT HANDLING:
 *    - Automatic 128-bit (16-byte) CSPRNG salt generation per password.
 *    - Defeats precomputed dictionary tables and rainbow tables.
 *    - Identical passwords yield distinct hashes.
 *
 * 3. WORK FACTOR (COST) CALIBRATION:
 *    - Exponential cost: 2^(cost) key expansion rounds.
 *    - Production recommendation: Cost 12 (targets ~250-500ms latency budget).
 *
 * 4. TIMING-ATTACK RESISTANT VERIFICATION:
 *    - Employs constant-time byte comparisons to defeat side-channel timing attacks.
 * ===============================================================================
 */

const bcrypt = require("bcryptjs");
const assert = require("assert");

/**
 * Hashes a plaintext password using bcrypt with automatic salting.
 * @param {string} password - Candidate password.
 * @param {number} workFactor - Logarithmic work factor (cost). Default: 12.
 * @returns {Promise<string>} Salted bcrypt hash in Modular Crypt Format.
 */
async function hashPassword(password, workFactor = 12) {
  if (!password || typeof password !== "string") {
    throw new Error("Password must be a non-empty string.");
  }
  const salt = await bcrypt.genSalt(workFactor);
  return await bcrypt.hash(password, salt);
}

/**
 * Verifies a candidate password against a stored bcrypt hash in constant time.
 * @param {string} password - Candidate password.
 * @param {string} storedHash - Stored bcrypt hash.
 * @returns {Promise<boolean>} True if match, false otherwise.
 */
async function verifyPassword(password, storedHash) {
  return await bcrypt.compare(password, storedHash);
}

/**
 * Breaks down the modular crypt format anatomy of a bcrypt hash string.
 * @param {string} hashStr - bcrypt hash.
 * @returns {object} Dissected parts.
 */
function dissectBcryptHash(hashStr) {
  const parts = hashStr.split("$");
  if (parts.length < 4) return { error: "Invalid format" };

  const prefix = parts[1];
  const cost = parts[2];
  const saltAndHash = parts[3];
  const salt = saltAndHash.slice(0, 22);
  const hash = saltAndHash.slice(22);

  return {
    prefix: `$${prefix}$ (bcrypt identifier)`,
    work_factor: `${cost} (2^${cost} = ${(2 ** Number(cost)).toLocaleString()} rounds)`,
    salt: `${salt} (128-bit base64-encoded salt)`,
    hash_checksum: `${hash} (Blowfish cipher output)`,
  };
}

async function main() {
  console.log("=".repeat(80));
  console.log("RABTECH TASK 05: BCRYPT PASSWORD HASHING DEMONSTRATION (NODE.JS)");
  console.log("=".repeat(80));

  const demoPassword = "CorrectHorseBatteryStaple!#2026";
  const workFactor = 12;

  // 1. Hash Demo Password
  console.log(`\n[STEP 1] Hashing Demo Password with bcrypt (Work Factor = ${workFactor})...`);
  console.log("  [NOTE] Plaintext password is never logged or exposed in unhashed form.");
  console.log(`  [+] Password Length:   ${demoPassword.length} characters`);
  console.log(`  [+] Work Factor (Cost): ${workFactor} (2^${workFactor} = ${2 ** workFactor} iterations)`);

  const t0 = performance.now();
  const storedHash = await hashPassword(demoPassword, workFactor);
  const elapsedMs = performance.now() - t0;

  console.log(`  [+] Hashing Duration:   ${elapsedMs.toFixed(2)} ms`);
  console.log(`  [+] Generated Hash:     ${storedHash}`);
  console.log("  [PASS] Password Hash Generated.");

  // 2. Dissect Modular Crypt Format
  console.log("\n[STEP 2] Dissecting bcrypt Modular Crypt Format Anatomy:");
  const anatomy = dissectBcryptHash(storedHash);
  for (const [k, v] of Object.entries(anatomy)) {
    const label = k.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
    console.log(`  [+] ${label.padEnd(15)}: ${v}`);
  }

  // 3. Demonstrate Salt Uniqueness
  console.log("\n[STEP 3] Demonstrating Automatic Salt Uniqueness:");
  console.log("  [*] Hashing identical password a second time...");
  const secondHash = await hashPassword(demoPassword, workFactor);
  console.log(`  [+] First Hash:  ${storedHash}`);
  console.log(`  [+] Second Hash: ${secondHash}`);
  const hashesDiffer = storedHash !== secondHash;
  console.log(`  [+] Hashes Differ: ${hashesDiffer} (Unique salt generated per invocation)`);
  assert(hashesDiffer, "CRITICAL ERROR: Identical salt generated!");
  console.log("  [PASS] Salt Uniqueness Confirmed: Eliminates rainbow tables & duplicate collisions.");

  // 4. Verify Legitimate Password
  console.log("\n[STEP 4] Verifying Legitimate Password...");
  const v0 = performance.now();
  const isValid = await verifyPassword(demoPassword, storedHash);
  const verifyElapsedMs = performance.now() - v0;
  console.log(`  [+] Verification Time:   ${verifyElapsedMs.toFixed(2)} ms`);
  console.log(`  [+] Verification Result: ${isValid}`);
  assert.strictEqual(isValid, true, "Legitimate password failed verification!");
  console.log("  [PASS] Legitimate Password Verified Successfully.");

  // 5. Verify Rejection of Wrong Password
  console.log("\n[STEP 5] Testing Rejection of Incorrect Password...");
  const wrongPassword = "WrongPasswordAttempt!#2026";
  console.log("  [*] Attempting verification with incorrect candidate...");
  const isWrongValid = await verifyPassword(wrongPassword, storedHash);
  console.log(`  [+] Verification Result: ${isWrongValid}`);
  assert.strictEqual(isWrongValid, false, "Wrong password was accepted!");
  console.log("  [PASS] Incorrect Password Correctly Rejected (Constant-Time Safe Comparison).");

  // 6. Calibrate Work Factors
  console.log("\n[STEP 6] Calibrating Work Factor (Production Benchmarks):");
  for (const cost of [8, 10, 12]) {
    const start = performance.now();
    await hashPassword("BenchmarkTestPass123", cost);
    const duration = performance.now() - start;
    const rounds = (2 ** cost).toString().padStart(5, " ");
    console.log(`  [+] Cost ${cost.toString().padStart(2, " ")} (2^${cost} = ${rounds} rounds): ${duration.toFixed(2).padStart(7, " ")} ms`);
  }
  console.log("  [INFO] Recommended Production Baseline: Cost 12 (target 250-500ms latency budget).");

  console.log("\n" + "=".repeat(80));
  console.log("ALL BCRYPT PASSWORD HASHING TEST ASSERTIONS PASSED SUCCESSFULLY (NODE.JS)");
  console.log("=".repeat(80));
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exit(1);
});
