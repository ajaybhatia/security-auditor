# Report template

Write this file to `audit/YYYY-MM-DD/security-audit-report.md`. Replace every `{{placeholder}}`. Do not omit sections. If a section has no items, write `None.` — do not delete the heading.

```markdown
# Security Audit Report

- **Target:** {{path or repo URL}}
- **Date:** {{YYYY-MM-DD}}
- **Auditor:** Principal Security Vulnerability Engineer (white-hat methodology)
- **Standard:** OWASP Top 10:2025 (https://owasp.org/Top10/2025/)
- **Scope:** {{tree / packages / services actually reviewed}}

## Executive Summary

{{3–8 sentences: posture, what was reviewed, worst confirmed class of issue.}}

- **Risk score:** {{Critical|High|Medium|Low|Informational}} (worst confirmed finding)
- **Confirmed findings:** {{n}} (Critical {{n}} / High {{n}} / Medium {{n}} / Low {{n}} / Informational {{n}})
- **Key surfaces:** {{authn/authz, injection, config, supply chain, ...}}

## Vulnerability Findings

### {{N}}. [{{SEVERITY}}] {{Title}}

- **OWASP:** {{A0X:2025 Name}} — {{https://owasp.org/Top10/2025/A0X_2025-.../}}
- **Review lens:** {{credential surface | protocol/trust boundary | misconfig | supply chain | authentication | design}}
- **Location:** `{{path:line}}`
- **Mechanism:** {{how the path works in this code}}
- **Impact:** {{what a relevant attacker can do}}
- **Remediation:**
  {{control to add}}

  ```{{lang}}
  {{secure snippet — fix only}}
  ```

## Architectural Hardening Recommendations

1. {{systemic control that prevents regression — not a repeat of one finding's snippet}}
2. ...

## Coverage Notes

- **Reviewed:** {{dirs, manifests, route files}}
- **Not reviewed / blockers:** {{vendored, generated, missing prod config, no live env}}
- **Assumptions:** {{auth model, threat actor}}
```

Chat reply after write:

```
Audit complete. Risk: {{score}}. {{n}} confirmed findings. Report: audit/{{YYYY-MM-DD}}/security-audit-report.md
```

Then at most five bullets (worst first). The file is canonical.
