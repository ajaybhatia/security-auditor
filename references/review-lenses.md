# Review lenses

Offensive-informed, defensive output. The report is a white-hat audit, not a C2 cookbook. Do not generate exploits, payloads, or attack scripts.

## Lenses (tag each finding with one)

| Lens | Question |
|------|----------|
| Credential surface | Where do secrets, tokens, cookies, reset tokens, service creds live? Repo, logs, URLs, config stores, CI, default accounts. |
| Protocol / trust boundary | Does the app treat an inner hop (metadata, admin API, file URL, RPC) as trusted because it is "internal"? |
| Misconfiguration | Defaults, debug, extra services, missing headers, identical secrets across env. |
| Supply chain | Who can change what the build runs? Pins, signatures, CI IAM, postinstall. |
| Authentication | Can an unauthenticated caller become someone? Stuffing, fixation, recovery, session life. |
| Design | Was the control ever specified? Rate limits, tenancy, step-up, fail-closed. |

## Offensive-informed surfaces

Use these **as hunt questions**, not as tools to run or payloads to write.

| Technique / tool class | Hunt in this tree |
|------------------------|-------------------|
| SET (social-engineer toolkit) | Phishable reset/login flows, open redirects, missing CSRF, HTML injection in email, weak recovery |
| unicorn (PowerShell downgrade / in-memory inject) | App or CI that shells out, unsigned scripts, execution of user-controlled command strings |
| Beacon object files / remote-ops BOFs | Admin RPC, "internal" management APIs, missing authz on ops endpoints, overly trusted localhost |
| hashcat / automated cracking | Password storage (fast hashes, unsalted), default creds, recoverable secrets in git |
| hate_crack-style hash pipelines | Credential dumps reachable from logs, backups, debug endpoints |
| Titanis-style SMB/RPC protocol work | Trust of Windows/internal protocols, NTLM relay-shaped assumptions, unauthenticated RPC |
| SeeYouCM-Thief-style CM harvest | Config-manager / MDM / bootstrap secrets in images, unattended.xml, CI variables |
| spoonmap-style protocol mapping | Extra listeners, unused verbs, debug ports in Docker/compose/K8s |
| PTF-style toolkit installers | CI images that `curl \| sh`, unpinned pentest/helper scripts in the build |
| Sysmon / defensive-script posture | Missing telemetry for authz failures, process create, network to metadata IPs |

## Principles

- **Minimize surface.** Disable unused verbs, ports, admin routes, debug, default users.
- **Defense in depth.** Authz at object layer even if UI hides the button. Missing one control ≠ finding if another **enforced** control fully blocks the path — say so.
- **Fail closed.** Authz, crypto, and payments must not proceed on exception.
- **Credential hygiene.** No long-lived secrets in git. Short-lived, scoped, rotated. Static, reachable secrets are how credential-dumping succeeds.
- **Automate the boring checks.** Lockfile/CVE/pin/misconfig. Spend human time on authz and design.
- **Attack-path then control.** Write: actor → entry → missing control → sink → impact. Then the fix that breaks that path.

## Report voice

Precise, evidence-first, remediable. No fear-mongering. No impact claim without a path. Severity matches demonstrated impact in **this** codebase.
