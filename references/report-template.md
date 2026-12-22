# Report template

Fill in every section. An empty section says `None.` Mask secrets, and quote text from the target as evidence only.

```markdown
# Security Audit Report

- **Target:** {{path or repo URL}}
- **Date:** {{YYYY-MM-DD}}
- **Coverage:** {{COMPLETE for the critical and code tiers | PARTIAL: what was not checked}}
- **Method:** static review and scanners. No code from the target was run {{or: list what was run, with the user's approval}}.

## Summary

{{Start with what was not checked, if anything. Then 3–6 sentences: posture, worst confirmed issue, what to fix first.}}

- **Risk:** {{worst confirmed severity}}
- **Confirmed:** Critical {{n}}, High {{n}}, Medium {{n}}, Low {{n}}, Informational {{n}}
- **Likely, needs a check:** {{n}}

## Threat model

- **Entry points:** {{path:line}}
- **Roles and identities:** {{...}}
- **Trust boundaries:** {{...}}
- **Sensitive data:** {{...}}
- **Attackers considered:** {{anonymous, logged-in user, other tenant, author of content a model reads, contributor, dependency publisher}}
- **Model call sites:** {{one line each: input → tools and data → output → what stops it, or "no model use found"}}

## Confirmed findings

### {{N}}. [{{SEVERITY}}] {{Title}}

- **OWASP:** {{ID:edition Name}} — {{URL}}
- **Location:** source `{{path:line}}` → sink `{{path:line}}`
- **Mechanism:** {{the path, hop by hop, and the missing control}}
- **Impact:** {{who can do what}}
- **Verified by:** {{guards looked for and not found}}
- **Fix:** {{the control to add}}

  ```{{lang}}
  {{secure snippet, fix only}}
  ```

## Likely findings

{{Same block, with "Unseen hop:" and "How to check:" in place of "Verified by:".}}

## Dismissed leads

| Lead | Why it is safe |
|---|---|
| {{rule or suspicion, path:line}} | {{guard at path:line}} |

{{Group repeats of one rule on one line, with a count.}}

## Hardening

1. {{a systemic control that prevents a class of finding}}

## Coverage

{{Output of `audit.py coverage`, unedited.}}

Reads are recorded by the auditor, not measured.

| Scanner | Status | Detail |
|---|---|---|
| {{every scanner in scans.json}} | {{ran, missing, failed, skipped or not-applicable}} | {{...}} |

- **Not visible from the repository:** {{production config, branch protection, cloud settings}}
- **Assumptions:** {{...}}
```
