# Assessment method

Offensive-informed, defensive output. Think attacker path; write defender fix. No weaponized requests.

## Inventory (do this first)

1. Language/runtime, frameworks, package manifests + lockfiles, IaC, CI, containers, env templates.
2. Entry points: HTTP/GraphQL/RPC/WS routes, CLI, jobs, webhooks, file parsers, message consumers.
3. Identity: session/JWT/API keys, RBAC/ACL, multi-tenancy keys, password storage.
4. Trust boundaries: user → app, app → DB, app → cloud metadata, app → shell, CI → prod.
5. Secrets: `.env*`, `*secret*`, keys in repo, CI variables referenced in plaintext.

Skip generated vendor trees unless the app vendors and executes them. Do not skip `package.json` / `requirements.txt` / `go.mod` / `Cargo.toml` / lockfiles.

## Data flow

For each untrusted source (request body/query/header/path, uploaded file, webhook, queue message, env from untrusted deploy):

1. Find the handler.
2. Follow to sinks: SQL/command/HTML/redirect/filesystem/deserialize/ssrf/eval/log/authz decision/crypto.
3. On every path, is there: authn, authz (object-level), allowlist validation, parameterization, integrity check?
4. Confirm with `file:line` at source, missing control, and sink. If any hop is guesswork, mark Informational or drop.

No finding without a reachable path **or** an explicit hardening note that says it is not a demonstrated exploit path.

## Surfaces (minimum)

| Surface | Look at |
|---------|---------|
| Access control | middleware vs handler, IDOR, tenant ID from client, CSRF, SSRF |
| Config | debug, CORS, headers, default accounts, public buckets, Dockerfile USER |
| Supply chain | pins, lockfiles, install scripts, CI permissions, unsigned actions |
| Crypto | TLS, password hash, JWT alg, key storage, random |
| Injection | queries, templates, shell, LDAP, headers |
| Design | rate limit, step-up auth, trust-the-client prices/roles |
| Authn | login, reset, session, MFA, enumeration |
| Integrity | deserialize, webhooks, updates, artifact verify |
| Logging | login/authz failures, PII in logs, alerting |
| Exceptions | fail-open, stack traces, rollback, leak-on-error |

## Dual-use / scope

Authorized AppSec of the workspace (or the repo the user named) only. Refuse: DoS recipes, mass targeting, supply-chain compromise how-tos, detection evasion for malice, exploit/PoC/malware. If they ask for both a fix and an exploit, ship the fix and decline the exploit.

## Evidence bar

- Quote or cite the exact line. Line numbers from the file you read, not from memory.
- Distinguish **confirmed** (path exists in this tree) vs **Informational** (hardening).
- Do not report "could be XSS" because a template exists. Show the interpolation.
- Dependencies: name package, version, why it is a problem (unpinned, known-malicious pattern, install script). Do not dump a CVE encyclopedia without reachability.
