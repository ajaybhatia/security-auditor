# OWASP Top 10:2025

Index: https://owasp.org/Top10/2025/

Use **2025 IDs only**. Do not label findings with 2021 IDs.

| 2025 | Name | Spec | 2021 cousin (do not use as ID) |
|------|------|------|--------------------------------|
| A01:2025 | Broken Access Control | [A01](https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/) | A01:2021 same name |
| A02:2025 | Security Misconfiguration | [A02](https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/) | A05:2021 |
| A03:2025 | Software Supply Chain Failures | [A03](https://owasp.org/Top10/2025/A03_2025-Software_Supply_Chain_Failures/) | A06:2021 known-vulnerable components — **scope is now the whole chain** |
| A04:2025 | Cryptographic Failures | [A04](https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/) | A02:2021 |
| A05:2025 | Injection | [A05](https://owasp.org/Top10/2025/A05_2025-Injection/) | A03:2021 |
| A06:2025 | Insecure Design | [A06](https://owasp.org/Top10/2025/A06_2025-Insecure_Design/) | A04:2021 |
| A07:2025 | Authentication Failures | [A07](https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/) | A07:2021 identification and auth |
| A08:2025 | Software or Data Integrity Failures | [A08](https://owasp.org/Top10/2025/A08_2025-Software_or_Data_Integrity_Failures/) | A08:2021 |
| A09:2025 | Security Logging and Alerting Failures | [A09](https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/) | A09:2021 logging and monitoring |
| A10:2025 | Mishandling of Exceptional Conditions | [A10](https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/) | **new in 2025** |

Finding line must include the spec URL for the mapped category.

## Hunt list

**A01 Broken Access Control** — missing/incorrect authz, IDOR (`id=` as access), CSRF, SSRF, forced browsing, JWT without server-side revoke, CORS `*` + credentials. Deny-by-default? Ownership checks on every object?

**A02 Security Misconfiguration** — default creds, debug left on, directory listing, missing security headers, overly open CORS/CSP, cloud buckets public, verbose errors, XML XXE, secrets in config files, cookie flags missing.

**A03 Software Supply Chain Failures** — unpinned/unscanned deps, lockfile drift, unsigned artifacts, CI weaker than prod, no SBOM, install-from-URL, postinstall scripts, compromised maintainer patterns, missing MFA on package publish. Broader than "old CVE on a lib".

**A04 Cryptographic Failures** — HTTP for sensitive data, MD5/SHA1/DES, ECB, static IV, hardcoded keys, home-rolled crypto, unsalted/fast password hashes, TLS < 1.2, secrets in logs/URLs.

**A05 Injection** — SQL/NoSQL/OS/LDAP/EL/template/header. String-built queries, `exec`/`eval`/shell=True, unsanitized HTML, ORM `.raw` / `$where`. Parameterize or don't send to an interpreter.

**A06 Insecure Design** — no threat model, missing rate limits, trust-the-client workflows, enumerable tokens, multi-tenant bleed, "security in the UI only", missing misuse cases.

**A07 Authentication Failures** — credential stuffing unthrottled, default/weak passwords, session ID in URL, no invalidation on logout, session fixation, weak recovery, plaintext passwords, missing MFA on admin, user enumeration via error text.

**A08 Integrity Failures** — insecure deserialization, unsigned auto-update, untrusted plugins/CDNs, CI that anyone can push-to-prod, unsigned webhooks, integrity-unchecked artifacts.

**A09 Logging and Alerting Failures** — authz/login failures not logged, logs without user context, PII in logs, log injection, no alerts on repeated failures, local-only logs, no integrity on audit trail, SOC-unusable volume.

**A10 Exceptional Conditions** — fail-open authz/crypto, swallowed exceptions, stack traces to clients, missing rollback, resource leaks on error, unchecked return values, catch-all that continues as success.

## Finding block (copy)

```
### [SEVERITY] Title
- **OWASP:** A0X:2025 Name — https://owasp.org/Top10/2025/A0X_2025-.../
- **Review lens:** (credential surface | protocol/trust boundary | misconfig | supply chain | authn | design)
- **Location:** `path/to/file.ext:LINE`
- **Mechanism:** how untrusted input / missing control reaches the sink
- **Impact:** what an attacker who is in-scope can actually do
- **Remediation:** guidance + secure snippet (fix only, no payload)
```
