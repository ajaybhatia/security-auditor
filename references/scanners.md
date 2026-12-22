# Scanners

`audit.py scan` runs what is installed, in parallel, and records every result and gap in `AUDIT/scans.json`, with raw output in `AUDIT/raw/`.

| Name | Covers | Install (macOS; ask the user first) |
|---|---|---|
| `gitleaks-files`, `gitleaks-history` | Secrets in the tree and in all git refs | `brew install gitleaks` |
| `osv-scanner` | Known vulnerabilities in dependencies | `brew install osv-scanner` |
| `trivy` | Container, Kubernetes, Helm, CloudFormation and ARM misconfiguration; dependencies; secrets | `brew install trivy` |
| `semgrep` | Code patterns, GitHub Actions, Terraform, AI and MCP rules | `brew install semgrep` |

Offer to install a missing tool. Without it, cover that row by reading and record the gap.

## Why the wrapper

These were tested on 22 December 2026 with gitleaks 8.30.1, osv-scanner 2.8.0, trivy 0.77.0 and semgrep 1.190.0. Keep the same protections when running anything by hand.

- **The target can hide its own findings.** `.gitleaks.toml`, `.gitleaksignore`, `.trivyignore`, `trivy.yaml`, `osv-scanner.toml`, `.semgrepignore` and inline comments all suppress results by default. The wrapper overrides them and works from an empty folder. Trivy's inline `trivy:ignore` comments have no override; the inventory lists files that contain one.
- **`gitleaks git` can run the target's code**, through a `textconv` program in `.git/config`. The wrapper scans a mirror clone.
- **OSV's Rust call analysis runs `build.rs`.** Call analysis is off, so reachability is yours to judge.
- **Trivy downloads Terraform modules from URLs the target names**, even with `--offline-scan`. Its Terraform check is off unless `--allow-remote-modules` is passed, which suits only the user's own code.

## Limits

- History covers refs only. Unreachable commits, the reflog, submodules and nested repositories are not scanned. A shallow clone has little history.
- Semgrep's community edition analyses within one file or function, so it misses flows across files. It also skips large files.
- Trivy's Ansible check is not enabled.
- None of these understand authorization, business logic, races or prompt injection. A clean scan says little about them.
- `cargo audit`, `govulncheck`, `npm audit` and test suites run toolchains inside the target. They need the user's yes.
