# Enterprise Secret Storage & Confidentiality Architecture

> **RabTech Academy Internship — Task 05: Cryptography, Key Management & Secure Auth**  
> **Author:** Rushikesh Nirmal  
> **Security Mandate:** *Secrets must never be hardcoded in source code, committed to version control, or exposed in client bundles.*

---

## 1. The Core Secret Governance Rule

> [!CAUTION]
> **ZERO HARDCODED CREDENTIALS RULE**  
> Under no circumstances may application secrets, database passwords, private keys, API tokens, or cryptographic master keys be hardcoded in application source code, configuration files, Dockerfiles, or committed to Git repositories. Once committed, a credential must be treated as permanently compromised and immediately revoked, even if deleted in a subsequent commit.

---

## 2. Taxonomy of Application Secrets

Modern applications handle diverse secret classes with distinct threat profiles and lifecycles:

| Secret Category | Description | Primary Exposure Risks | Recommended Storage Tier |
|---|---|---|---|
| **Cryptographic Private Keys** | RSA/ECDSA private keys for TLS, token signing, or mTLS. | Impersonation, MITM, signature forgery. | Hardware Security Module (HSM) / Cloud KMS. |
| **Symmetric Master Keys** | AES-256 Root Key Encryption Keys (KEKs). | Complete database compromise. | FIPS 140-3 Cloud KMS Key Rings. |
| **Database Credentials** | Usernames and passwords for relational/NoSQL datastores. | Data exfiltration, ransomware, data wipe. | Dynamic Secret Manager with automated 30-day rotation. |
| **Third-Party API Keys** | Stripe, SendGrid, AWS access tokens. | Unauthorized billing, quota exhaustion, data breach. | Secret Manager with IAM role-bound access. |
| **Session & JWT Secrets** | HMAC symmetric signing secrets for user auth tokens. | Session hijacking, privilege escalation. | Secret Manager injected at container runtime. |

---

## 3. Storage Mediums: Pitfalls vs. Hardened Architectures

```
RISK LEVEL: HIGH                                                  RISK LEVEL: ZERO-TRUST
----------------------------------------------------------------------------------------
[ Hardcoded Source ] ──► [ .env Files ] ──► [ Plain Env Vars ] ──► [ Enterprise Vault ]
  (Fatal Error)         (Repo Leak Risk)    (Memory/Proc Leaks)     (Encrypted, Audited)
```

### 3.1 Why Environment Variables (`.env`) Fall Short
Many software teams rely on environment variables as their standard secret mechanism. While superior to hardcoding, environment variables present documented operational vulnerabilities:
1. **Accidental Exposure in Child Processes:** Environment variables are inherited by child processes (`fork()`), increasing exposure to third-party debugging libraries.
2. **Container & System Inspection:** Commands such as `docker inspect <container>` or reading `/proc/<pid>/environ` in Linux expose all environment variables in plaintext to any user with root or docker-group privileges.
3. **Crash Reports & Log Leaks:** Modern application performance monitoring (APM) tools (e.g., Sentry, Datadog) capture process environment blocks during unhandled crashes, frequently transmitting production database passwords into third-party log collectors.
4. **Static Lifecycles:** Environment variables cannot be rotated dynamically without terminating and restarting the running process.

### 3.2 Enterprise Secret Managers
Production systems must integrate dedicated, hardware-backed Secret Managers:
- **HashiCorp Vault:** Provides centralized secret management, dynamic short-lived credentials, PKI certificate authority as a service, and transparent data encryption.
- **AWS Secrets Manager:** Automatically rotates database credentials for Amazon RDS, integrates with IAM identity policies, and provides fine-grained VPC endpoint access.
- **Google Cloud Secret Manager:** Global, encrypted-by-default secret store integrated with Cloud Audit Logs and IAM Service Accounts.
- **Azure Key Vault:** Centralizes secrets, keys, and certificates with hardware-security guarantees and Azure AD managed identities.

---

## 4. Architectural Best Practices

### 4.1 Ephemeral, Just-In-Time (JIT) Dynamic Secrets
Rather than generating a static database password that lives for years, modern architectures utilize dynamic secret engines:
1. The application microservice authenticates to the Secret Manager using its instance identity (e.g., AWS IAM Role, Kubernetes Service Account Token).
2. The Secret Manager creates a dedicated, ephemeral database user (e.g., `app_usr_9f823a`) with a 1-hour Time-To-Live (TTL).
3. The application uses this dynamic credential.
4. When the lease expires, the Secret Manager automatically drops the database user, neutralizing the impact of any potential credential dump.

### 4.2 Principle of Least Privilege (PoLP)
- **Role-Based Access Control (RBAC):** Access to secrets must be partitioned strictly by service identity and environment. Development services must have zero access paths to production vaults.
- **Attribute-Based Access Control (ABAC):** Access policies evaluate request context, requiring requests to originate from specific CIDR IP ranges, VPC subnets, and designated corporate work hours.

### 4.3 Encryption at Rest and Encryption in Transit
- **In Transit:** All secret requests, API calls, and administrative sessions must be negotiated over **TLS 1.3** or **mTLS** (mutual TLS) using approved cipher suites (e.g., `TLS_AES_256_GCM_SHA384`), ensuring perfect forward secrecy (PFS).
- **At Rest:** Secrets stored within vaults must be encrypted using AES-256 in an envelope model with customer-managed keys (CMKs).

---

## 5. Audit Logging & Real-Time Anomaly Detection

Every access attempt on the secret store must produce a tamper-evident audit record containing:
- **Caller Identity:** IAM ARN or Service Account ID.
- **Action:** `secrets:GetSecretValue` or `vault:read`.
- **Target Secret:** URI of requested secret resource.
- **Network Metadata:** Source IP address, User-Agent, VPC endpoint ID.
- **Outcome:** Success or failure (access denied).

### Automated Detection Rules:
- **Velocity Thresholds:** Any service requesting more than 10 secret reads per minute triggers an automated rate-limit and alerts the Security Operations Center (SOC).
- **Geographic & Network Anomalies:** Secret access requests originating outside authorized cloud subnets (e.g., public internet IP) trigger an immediate automated credential freeze.
