# security-auditor

A security audit skill for coding agents. It traces untrusted input to dangerous sinks, runs the scanners you have installed, covers attacks on AI apps and agent-driven repositories, and states what it did not check.

[skills.sh/ajaybhatia/security-auditor](https://skills.sh/ajaybhatia/security-auditor)

## Install

```bash
npx skills add ajaybhatia/security-auditor
```

Needs Python 3.9+. Optional but recommended: `brew install gitleaks osv-scanner trivy semgrep`.

## What it covers

- **Classic application security:** access control, injection, SSRF, business logic, races, secrets including git history, dependencies, CI, containers and cloud config
- **Apps that call AI models:** direct and indirect prompt injection, tool and MCP abuse, excessive agency, unsafe model output, data leaks, RAG and memory poisoning, runaway spend
- **Repositories coding agents work in:** hostile instruction files, hooks, settings, skills, hidden text, AI agents in CI, lookalike packages

Findings map to the OWASP Top 10:2025, API Top 10 2023, LLM Top 10 2026 and Agentic Top 10 2026.

## How it works

1. Lists every file, so unread code shows up in the report
2. Runs the scanners with the target's own ignore files overridden, and names any that did not run
3. Reads the code file by file, then answers a short list of questions that span files
4. Tries to disprove each finding, and labels it Confirmed or Likely
5. Writes `audit/YYYY-MM-DD/security-audit-report.md`, which git ignores by default

It never runs the target's code or installs its packages without your yes. Reports contain a mechanism, `file:line` and a fix, not exploits.

By default the scan sends dependency names and versions to osv.dev and deps.dev, and downloads scanner rules. Ask for an offline scan to send nothing.

## Limits

This is a static review. It cannot see production settings, and it does not replace a penetration test. Model audits vary between runs, so repeat them on important code. The coverage table records what the auditor says it read.

## Development

```bash
python3 -I evals/test_audit.py       # free: tests the inventory, coverage and scanner wrapper
python3 -I evals/bench.py selftest   # free: checks the benchmark's answer key and scorer
python3 -I evals/bench.py plan       # free: shows the runs and the spending limit
```

`bench.py run` compares plain Claude, the previous skill and this one on samples with known weaknesses. It costs money and needs `--yes-spend`.
