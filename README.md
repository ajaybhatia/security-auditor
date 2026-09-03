# security-auditor

OWASP Top 10:2025 AppSec audit skill. Offensive-informed review, defensive report. Source→sink tracing, dated Markdown assessment.

[![skills.sh](https://skills.sh/b/ajaybhatia/security-auditor)](https://skills.sh/ajaybhatia/security-auditor)

## Install

```bash
npx skills add ajaybhatia/security-auditor
```

## Use when

- Security audit, vulnerability review, or pentest-style code assessment
- Hardening, defensive refactoring, or AppSec improvements
- Mapping findings to [OWASP Top 10:2025](https://owasp.org/Top10/2025/)

## What it does

1. Audits the current tree, or clones a GitHub URL if the workspace is empty
2. Traces untrusted input to sinks (authn/authz, injection, crypto, config, supply chain, integrity, logging, exceptions)
3. Maps each finding to an OWASP 2025 category + review lens
4. Writes `audit/YYYY-MM-DD/security-audit-report.md`

No exploit payloads, PoCs, or weaponized requests. Mechanism + `file:line` + a secure fix snippet.

## Output

```
audit/YYYY-MM-DD/security-audit-report.md
```

Each finding: title, OWASP ID + spec URL, review lens, location, mechanism, impact, remediation with a secure snippet.

## Layout

```
security-auditor/
├── SKILL.md
├── references/
│   ├── owasp-2025.md
│   ├── assessment.md
│   ├── review-lenses.md
│   └── report-template.md
└── scripts/
    └── init-audit-dir.sh
```
