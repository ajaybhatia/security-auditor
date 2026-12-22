#!/usr/bin/env python3
"""Coverage ledger and hardened scanner runner for the security-auditor skill.

  audit.py init TARGET [--out DIR]      inventory every file; prints the audit directory
  audit.py scan AUDIT [--offline]       run the installed scanners; writes scans.json
  audit.py read AUDIT FILE...           record files read in full
  audit.py read AUDIT FILE... --partial WHY | --skip WHY
  audit.py coverage AUDIT               print what was and was not read (exit 1 if gaps)

The target is untrusted. This script never runs its code, never installs its packages,
and never runs git inside it: a repository's own .git/config can name programs that git
executes. Standard library only, Python 3.9+. Run it with `python3 -I`.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

MAX_TEXT = 2_000_000  # bytes; larger text files are listed for a targeted read

DEP_DIRS = {"node_modules", ".venv", "venv", "site-packages", ".tox",
            "bower_components", ".gradle", ".terraform", "Pods"}
BUILD_DIRS = {"__pycache__", ".next", ".nuxt", ".turbo", ".cache", ".pytest_cache", ".mypy_cache", "coverage"}
MEDIA = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".woff", ".woff2", ".ttf",
         ".otf", ".eot", ".mp3", ".mp4", ".mov", ".wav", ".avif", ".heic"}
DOCS = {".md", ".mdx", ".rst", ".txt", ".adoc"}
DATA = {".csv", ".tsv", ".jsonl", ".ndjson", ".log", ".snap", ".po", ".map"}
CODE = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".go", ".rs", ".rb",
        ".php", ".java", ".kt", ".kts", ".scala", ".swift", ".c", ".h", ".cc", ".cpp", ".hpp",
        ".cs", ".m", ".mm", ".ex", ".exs", ".erl", ".clj", ".lua", ".pl", ".r", ".dart", ".sol",
        ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd", ".sql", ".html", ".htm", ".vue",
        ".svelte", ".astro", ".erb", ".ejs", ".hbs", ".j2", ".jinja", ".twig", ".graphql", ".gql",
        ".proto", ".ipynb", ".groovy", ".prisma", ".rules", ".svg"}
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
             "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock", "cargo.lock", "go.sum",
             "composer.lock", "gemfile.lock", "gradle.lockfile", "packages.lock.json",
             "pubspec.lock", "mix.lock", "podfile.lock"}
MANIFESTS = {"package.json", ".npmrc", ".yarnrc", ".yarnrc.yml", "pnpm-workspace.yaml",
             "bunfig.toml", "pyproject.toml", "setup.py", "setup.cfg", "pipfile", "pip.conf",
             "cargo.toml", "build.rs", "go.mod", "gemfile", "composer.json", "pom.xml",
             "build.gradle", "build.gradle.kts", "makefile", "justfile", "taskfile.yml",
             "conftest.py", ".pre-commit-config.yaml", "lefthook.yml", ".envrc", ".gitattributes",
             ".gitmodules", "mise.toml", ".mise.toml", ".tool-versions"}
DEPENDENCY_MANIFESTS = {"package.json", "pyproject.toml", "pipfile", "cargo.toml", "go.mod", "gemfile",
                        "composer.json", "pom.xml", "build.gradle", "build.gradle.kts", "pubspec.yaml"}
SUPPRESSORS = {".gitleaks.toml", ".gitleaksignore", ".semgrepignore", ".trivyignore",
               ".trivyignore.yaml", "trivy.yaml", "trivy-secret.yaml", "osv-scanner.toml",
               ".snyk", ".bandit", ".checkov.yaml", ".checkov.yml", "zizmor.yml"}
# Files a coding agent or an editor loads or runs when the repository is opened.
AGENT = re.compile(
    r"(^|/)(\.claude|\.claude-plugin|\.codex|\.codex-plugin|\.gemini|\.cursor|\.cursor-plugin|"
    r"\.windsurf|\.agents?|\.kiro|\.roo|\.continue|\.opencode|\.amazonq|\.junie|\.vscode|"
    r"\.devcontainer|\.idea|\.husky)/"
    r"|(^|/)(hooks|skills|agents|commands|prompts?)/.*\.(md|json|ya?ml|toml|sh)$"
    r"|(^|/)(claude(\.local)?\.md|agents(\.override)?\.md|gemini\.md|skill\.md|memory\.md|"
    r"\.?mcp\.json|\.cursorrules|\.windsurfrules|\.clinerules|\.goosehints|opencode\.jsonc?|"
    r"copilot-instructions\.md|[^/]+\.(prompt|instructions|chatmode)\.md|[^/]+\.mdc)$", re.I)
INFRA = re.compile(
    r"(^|/)(\.github/(workflows|actions)/|\.gitlab-ci|\.circleci/|jenkinsfile|azure-pipelines|"
    r"bitbucket-pipelines|\.buildkite/|cloudbuild|dockerfile|containerfile|docker-compose|"
    r"compose\.ya?ml|k8s/|kubernetes/|helm/|charts/|nginx|caddyfile|vercel\.json|netlify\.toml|"
    r"wrangler\.|fly\.toml|serverless\.|firebase\.json|firestore\.rules|storage\.rules|action\.ya?ml)"
    r"|\.(tf|tfvars|hcl|bicep)$|(^|/)dockerfile|\.dockerfile$", re.I)
SECRETISH = re.compile(r"(^|/)(\.env[^/]*|[^/]*(secret|credential)[^/]*|id_rsa|id_ed25519|"
                       r"\.netrc|\.pypirc)$|\.(pem|key|p12|pfx|jks|keystore)$", re.I)
SENSITIVE_PATH = re.compile(
    r"auth|login|session|token|jwt|oauth|saml|passw|crypt|permission|polic(y|ies)|rbac|acl|admin|"
    r"middleware|guard|tenant|payment|billing|checkout|webhook|upload|route|controller|handler|"
    r"resolver|(^|/)api/|llm|agent|prompt|(^|/)rag|embedding|mcp|tool", re.I)
SENSITIVE_CODE = re.compile(
    r"\beval\(|\bexec\w*\(|child_process|subprocess|os\.system|shell\s*=\s*True|dangerouslySetInnerHTML|"
    r"innerHTML|v-html|\|\s*safe\b|\$where|\.raw\(|\$queryRawUnsafe|\bexecute\(|pickle|yaml\.load|"
    r"unserialize|ObjectInputStream|@app\.(route|get|post|put|patch|delete)|"
    r"\b(app|router)\.(get|post|put|patch|delete|use|all)\(|http\.HandleFunc|requests\.|httpx|"
    r"\bfetch\(|axios|urllib|res\.redirect|jsonwebtoken|bcrypt|hashlib|createHash|Math\.random|"
    r"anthropic|openai|bedrock|vertexai|google\.genai|generativeai|langchain|llama_index|litellm|"
    r"ollama|ai-sdk|from ['\"]ai['\"]|modelcontextprotocol|FastMCP|tool_use|tool_calls|messages\.create", re.I)
INLINE_SUPPRESS = re.compile(r"\bnosemgrep\b|\bnosem\b|gitleaks:allow|trivy:ignore|#\s*nosec\b|"
                             r"checkov:skip|tfsec:ignore|zizmor:\s*ignore|hadolint ignore", re.I)
GIT_EXEC_KEY = re.compile(
    r"^\s*(fsmonitor|hookspath|sshcommand|askpass|pager|editor|external|textconv|clean|smudge|process|"
    r"command|cmd|helper|gitproxy|program|uploadpack|receivepack|driver|vcs|path)\s*=\s*(.+)$", re.I)

CODE_TIERS = ("critical", "code")
TIERS = ("critical", "code", "other", "scan-only", "excluded")


def die(msg):
    sys.exit("audit.py: " + msg)


def show(value):
    """Make a repository-supplied string safe to print on a terminal."""
    return "".join(c if c.isprintable() else "\\u%04x" % ord(c) for c in str(value))


def clean_env():
    keep = {"PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "USER", "XDG_CACHE_HOME", "HTTP_PROXY",
            "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "SSL_CERT_FILE",
            "SSL_CERT_DIR"}
    return {k: v for k, v in os.environ.items() if k in keep}


def save(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", errors="backslashreplace") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


def load(audit, name="inventory.json"):
    path = os.path.join(audit, name)
    if not os.path.isfile(path):
        die("%s not found; run `audit.py init TARGET` first" % path)
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------- inventory ----------

def hidden_text(text):
    """Text a person reviewing the file would probably not see."""
    out = []
    tags = [c for c in text if 0xE0000 <= ord(c) <= 0xE007F]
    # Flag emoji for England, Scotland and Wales use five or six tag characters each.
    if len(tags) > 6 * max(1, text.count("\U0001F3F4")) or (tags and "\U0001F3F4" not in text):
        out.append("invisible Unicode tag characters (%d)" % len(tags))
    if re.search("[\u202a-\u202e\u2066-\u2069]", text):
        out.append("bidirectional control characters")
    if re.search("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{3,}", text):
        out.append("run of variation selectors (possible hidden data)")
    if re.search("[\x20-\x7e][\u200b\u200c\u200d\u2060\ufeff]+[\x20-\x7e]", text):
        out.append("zero-width characters inside ASCII text")
    if re.search(r"\S[ \t]{200,}\S", text):
        out.append("content pushed off-screen by 200+ spaces")
    return out


def classify(rel, path, size):
    """Return (tier, reason, line count, signals) for a regular file."""
    name = rel.rsplit("/", 1)[-1].lower()
    ext = os.path.splitext(name)[1]
    signals = []
    if ext in MEDIA:
        return "excluded", "media or font", 0, signals
    with open(path, "rb") as f:
        raw = f.read(MAX_TEXT)
    if b"\0" in raw[:8192] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        run = raw[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xcf") or raw[:2] == b"MZ"
        if run:
            signals.append("compiled executable in the tree")
        return "excluded", "binary", 0, signals
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
    lines = text.count("\n") + (0 if text.endswith("\n") or not text else 1)
    signals += hidden_text(text)
    if size > MAX_TEXT:
        signals.append("over %d bytes: only the start was inspected here" % MAX_TEXT)
    if name in SUPPRESSORS:
        signals.append("scanner suppression file (overridden by `scan`)")
        return "critical", "scanner suppression", lines, signals
    if name not in LOCKFILES and INLINE_SUPPRESS.search(text):
        signals.append("inline scanner suppression comment")
    if AGENT.search(rel):
        if ext in DOCS | {".mdc"} and "<!--" in text:
            signals.append("HTML comment in an agent instruction file")
        return "critical", "agent or editor config", lines, signals
    if SECRETISH.search(rel):
        return "critical", "possible secret", lines, signals
    if INFRA.search(rel):
        return "critical", "CI, container or infrastructure", lines, signals
    if name in LOCKFILES:
        return "scan-only", "lockfile", lines, signals
    if name in MANIFESTS or re.match(r"(requirements|constraints).*\.(txt|in)$", name):
        return "critical", "manifest or build script", lines, signals
    if ".min." in name or ext == ".map" or (size > 50_000 and lines and size / lines > 1000):
        return "scan-only", "minified or generated", lines, signals
    if ext in CODE or raw.startswith(b"#!"):
        if SENSITIVE_PATH.search(rel) or SENSITIVE_CODE.search(text):
            return "critical", "security-relevant code", lines, signals
        return "code", "source", lines, signals
    if ext in DATA:
        return "scan-only", "data", lines, signals
    return "other", "docs" if ext in DOCS else "config or other", lines, signals


def git_leads(target):
    """Read .git as plain text. Running git here could execute what it configures."""
    leads, git = [], os.path.join(target, ".git")
    if os.path.islink(git):
        return ["`.git` is a symlink; history scan skipped"]
    if os.path.isfile(git):
        return ["`.git` is a pointer file (worktree or submodule)"]
    for name in ("config", "config.worktree"):
        path = os.path.join(git, name)
        if not os.path.isfile(path):
            continue
        section = ""
        with open(path, encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                head = re.match(r"\s*\[([^\]]+)\]", line)
                if head:
                    section = head.group(1).strip()
                    line = line[head.end():]
                key = GIT_EXEC_KEY.match(line)
                sec = section.lower()
                if key and not (key.group(1).lower() == "path" and not sec.startswith("include")):
                    if key.group(2).strip().lower() not in ("true", "false"):
                        leads.append(".git/%s:%d [%s] %s names a program or extra config"
                                     % (name, n, section, key.group(1)))
                elif sec.startswith("alias") and re.search(r"=\s*[\"']?!", line):
                    leads.append(".git/%s:%d alias runs a shell command" % (name, n))
                if re.search(r"://[^/\s:@]+:[^/\s@]+@", line):
                    leads.append(".git/%s:%d URL contains a credential" % (name, n))
    hooks = os.path.join(git, "hooks")
    if os.path.isdir(hooks):
        leads += [".git/hooks/%s is an active hook" % h for h in sorted(os.listdir(hooks))
                  if not h.endswith(".sample")]
    if os.path.exists(os.path.join(git, "shallow")):
        leads.append("shallow clone: older history is absent, so the history scan is incomplete")
    return leads


def cmd_init(args):
    target = os.path.realpath(args.target)
    if not os.path.isdir(target):
        die("not a directory: " + args.target)
    if args.out:
        base = os.path.abspath(args.out)
    else:
        parent = os.path.join(target, "audit")
        if os.path.islink(parent):
            die("%s is a symlink; pass --out DIR" % parent)
        base = os.path.join(parent, datetime.date.today().isoformat())
    audit, n = base, 2
    while os.path.lexists(audit):
        audit, n = "%s-%d" % (base, n), n + 1
    os.makedirs(audit)
    # Reports describe live weaknesses, so keep them out of commits by default.
    with open(os.path.join(audit, ".gitignore"), "w") as f:
        f.write("*\n")

    files, dirs, leads = {}, [], git_leads(target)
    unreadable = []
    for root, subdirs, names in os.walk(target, onerror=lambda e: unreadable.append(str(e.filename))):
        here = os.path.relpath(root, target)
        here = "" if here == "." else here.replace(os.sep, "/") + "/"
        keep = []
        for d in sorted(subdirs):
            full = os.path.join(root, d)
            if os.path.realpath(full) == os.path.realpath(audit):
                continue
            if os.path.islink(full):
                names.append(d)
            elif d == ".git":
                if here:
                    leads.append("nested git repository at %s: its history was not scanned" % show(here))
            elif d in DEP_DIRS or d in BUILD_DIRS:
                count = sum(len(x) for _, _, x in os.walk(full))
                dirs.append({"path": here + d + "/", "files": count,
                             "reason": "installed dependencies" if d in DEP_DIRS else "build output or cache"})
            else:
                keep.append(d)
        subdirs[:] = keep
        for name in sorted(names):
            full, rel = os.path.join(root, name), here + name
            entry = {"status": "unread", "note": ""}
            if os.path.islink(full):
                dest = os.path.realpath(full)
                inside = dest == target or dest.startswith(target + os.sep)
                entry.update(tier="excluded", reason="symlink, not followed", size=0, lines=0,
                             sha256="", signals=[] if inside else ["symlink leaves the repository"])
            elif not os.path.isfile(full):
                entry.update(tier="excluded", reason="not a regular file", size=0, lines=0, sha256="",
                             signals=[])
            else:
                try:
                    size = os.path.getsize(full)
                    tier, reason, lines, signals = classify(rel, full, size)
                    entry.update(tier=tier, reason=reason, size=size, lines=lines,
                                 sha256=digest(full), signals=signals)
                except OSError as e:
                    unreadable.append(rel)
                    entry.update(tier="critical", reason="unreadable: %s" % e.strerror, size=0, lines=0,
                                 sha256="", signals=["could not be opened"])
            files[rel] = entry
    save(os.path.join(audit, "inventory.json"),
         {"target": target, "created": datetime.datetime.now().isoformat(timespec="seconds"),
          "files": files, "excluded_dirs": dirs, "git_leads": leads, "unreadable": unreadable})
    print(audit)
    for tier in TIERS:
        group = [f for f in files.values() if f["tier"] == tier]
        print("  %-10s %5d files %8d lines" % (tier, len(group), sum(f["lines"] for f in group)))
    for d in dirs:
        print("  not inventoried: %s (%d files, %s)" % (show(d["path"]), d["files"], d["reason"]))
    flagged = [(p, s) for p, f in files.items() for s in f["signals"]]
    if leads or flagged:
        print("Leads to check (not findings):")
        for lead in leads:
            print("  " + show(lead))
        for path, signal in flagged[:60]:
            print("  %s: %s" % (show(path), signal))
        if len(flagged) > 60:
            print("  ... %d more in inventory.json" % (len(flagged) - 60))


# ---------- scanners ----------

def run(cmd, cwd, timeout, stdout=None):
    with open(stdout, "wb") if stdout else open(os.devnull, "wb") as out:
        p = subprocess.run(cmd, cwd=cwd, env=clean_env(), stdin=subprocess.DEVNULL, stdout=out,
                           stderr=subprocess.PIPE, timeout=timeout)
    return p.returncode, p.stderr.decode("utf-8", "replace")


def read_json(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return json.load(f)


def scan_gitleaks(ctx, history):
    out = ctx["raw"]("gitleaks-history" if history else "gitleaks-files")
    conf = os.path.join(ctx["neutral"], "gitleaks.toml")
    base = ["-c", conf, "-i", ctx["neutral"], "--ignore-gitleaks-allow", "--redact", "--no-banner",
            "-l", "error", "-f", "json", "-r", out, "--exit-code", "0", "--max-archive-depth", "2"]
    if history:
        git = os.path.join(ctx["target"], ".git")
        if not os.path.isdir(git) or os.path.islink(git):
            return {"status": "not-applicable", "detail": "no .git directory in the target"}
        # `gitleaks git` runs `git log -p`, which obeys textconv programs in the repository's own
        # config. A mirror clone leaves that config behind.
        mirror = os.path.join(ctx["tmp"], "mirror.git")
        rc, err = run(["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "clone",
                       "-q", "--mirror", "--no-local", "--template=", ctx["target"], mirror],
                      ctx["neutral"], ctx["timeout"])
        if rc:
            return {"status": "failed", "detail": "mirror clone: " + err.strip()[-300:]}
        rc, err = run(["gitleaks", "git", mirror, "--log-opts=--all"] + base, ctx["neutral"], ctx["timeout"])
    else:
        rc, err = run(["gitleaks", "dir", ctx["target"]] + base, ctx["neutral"], ctx["timeout"])
    if rc or not os.path.isfile(out):
        return {"status": "failed", "detail": err.strip()[-300:]}
    found = [{"rule": x["RuleID"], "file": ctx["rel"](x["File"]), "line": x["StartLine"],
              "commit": x.get("Commit", "")[:12]} for x in read_json(out) or []]
    return {"status": "ran", "findings": found, "detail": err.strip()[-300:]}


def scan_osv(ctx):
    out = ctx["raw"]("osv")
    cmd = ["osv-scanner", "scan", "source", "-r", "--no-ignore", "--config",
           os.path.join(ctx["neutral"], "osv-scanner.toml"),
           "--no-call-analysis=all",  # Rust call analysis would execute build.rs
           "--format", "json", "--output-file", out]
    if ctx["offline"]:
        cmd.append("--offline")
    rc, err = run(cmd + [ctx["target"]], ctx["neutral"], ctx["timeout"])
    if rc == 128:
        if ctx["manifests"]:
            return {"status": "skipped", "detail": "dependencies NOT checked: no lockfile beside "
                    + ", ".join(ctx["manifests"][:5])}
        return {"status": "not-applicable", "detail": "no dependency manifest found"}
    if rc not in (0, 1) or not os.path.isfile(out):
        return {"status": "failed", "detail": err.strip()[-300:]}
    found = []
    for res in read_json(out).get("results") or []:
        for pkg in res["packages"]:
            for group in pkg.get("groups") or []:
                found.append({"rule": group["ids"][0], "file": ctx["rel"](res["source"]["path"]), "line": 0,
                              "package": "%s@%s" % (pkg["package"]["name"], pkg["package"]["version"]),
                              "severity": group.get("max_severity", "")})
    return {"status": "ran", "findings": found}


def scan_trivy(ctx):
    out = ctx["raw"]("trivy")
    kinds = ["azure-arm", "cloudformation", "dockerfile", "helm", "kubernetes"]
    detail = ""
    if ctx["remote_modules"]:
        kinds += ["terraform", "terraformplan-json", "terraformplan-snapshot"]
    elif ctx["terraform"]:
        # Trivy downloads module URLs named by the repository, even with --offline-scan.
        detail = "Terraform check off (it fetches URLs the repository names); Semgrep covers .tf"
    cmd = ["trivy", "fs", "-q", "-f", "json", "-o", out, "--config=", "--ignorefile=", "--secret-config=",
           "--skip-version-check", "--disable-telemetry", "--scanners", "vuln,misconfig,secret",
           "--misconfig-scanners", ",".join(kinds)]
    if ctx["offline"]:
        cmd += ["--offline-scan", "--skip-db-update", "--skip-check-update"]
    rc, err = run(cmd + [ctx["target"]], ctx["neutral"], ctx["timeout"])
    if rc or not os.path.isfile(out):
        return {"status": "failed", "detail": err.strip()[-300:]}
    found = []
    for res in read_json(out).get("Results") or []:
        for key, rule in (("Vulnerabilities", "VulnerabilityID"), ("Misconfigurations", "ID"), ("Secrets", "RuleID")):
            for x in res.get(key) or []:
                item = {"rule": x[rule], "file": ctx["rel"](res["Target"]), "severity": x.get("Severity", ""),
                        "line": x.get("StartLine") or (x.get("CauseMetadata") or {}).get("StartLine") or 0}
                if key == "Vulnerabilities":
                    item["package"] = "%s@%s" % (x["PkgName"], x["InstalledVersion"])
                found.append(item)
    return {"status": "ran", "findings": found, "detail": detail}


def scan_semgrep(ctx):
    if ctx["offline"]:
        return {"status": "skipped", "detail": "rules come from the Semgrep registry; --offline was set"}
    out = ctx["raw"]("semgrep")
    packs = ["default", "security-audit", "owasp-top-ten", "trailofbits", "secrets", "command-injection",
             "github-actions", "ai-best-practices", "mcp"] + (["terraform"] if ctx["terraform"] else [])
    cmd = ["semgrep", "scan", "--metrics=off", "--disable-nosem", "--no-git-ignore",
           "--json", "-q", "--exclude", ".git"]
    for d in sorted(DEP_DIRS | BUILD_DIRS):
        cmd += ["--exclude", d]
    if ctx["audit"].startswith(ctx["target"] + os.sep):
        cmd += ["--exclude", ctx["rel"](ctx["audit"])]
    for p in packs:
        cmd += ["--config", "p/" + p]
    override = ["--x-ignore-semgrepignore-files"]  # unofficial flag, so allow for it vanishing
    rc, err = run(cmd + override + [ctx["target"]], ctx["neutral"], ctx["timeout"], out)
    detail = ""
    if rc not in (0, 1) and "x-ignore-semgrepignore" in err:
        rc, err = run(cmd + [ctx["target"]], ctx["neutral"], ctx["timeout"], out)
        detail = "this Semgrep cannot override .semgrepignore; tests/ and paths it lists were not scanned"
    try:
        data = read_json(out)
    except ValueError:
        return {"status": "failed", "detail": "exit %d: %s" % (rc, err.strip()[-300:])}
    if rc not in (0, 1):
        return {"status": "failed", "detail": "exit %d: %s" % (rc, json.dumps(data.get("errors"))[:300])}
    for x in data["results"]:  # matched lines may hold secrets
        x["extra"].pop("lines", None)
        x["extra"].pop("metavars", None)
    save(out, data)
    found = [{"rule": x["check_id"], "file": ctx["rel"](x["path"]), "line": x["start"]["line"],
              "severity": x["extra"].get("severity", "")} for x in data["results"]]
    bad = sorted({ctx["rel"](str(e.get("path", "?"))) for e in data.get("errors") or []})
    if bad:
        detail += "%s%d files not fully parsed: %s" % ("; " if detail else "", len(bad), ", ".join(bad[:10]))
    return {"status": "ran", "findings": found, "detail": detail, "files_scanned": len(data["paths"]["scanned"])}


SCANNERS = {
    "gitleaks-files": ("gitleaks", lambda c: scan_gitleaks(c, False)),
    "gitleaks-history": ("gitleaks", lambda c: scan_gitleaks(c, True)),
    "osv-scanner": ("osv-scanner", scan_osv),
    "trivy": ("trivy", scan_trivy),
    "semgrep": ("semgrep", scan_semgrep),
}


def cmd_scan(args):
    audit = os.path.realpath(args.audit)
    inv = load(audit)
    target = inv["target"]
    only = args.only.split(",") if args.only else list(SCANNERS)
    unknown = set(only) - set(SCANNERS)
    if unknown:
        die("unknown scanner: " + ", ".join(sorted(unknown)))
    raw_dir = os.path.join(audit, "raw")
    os.makedirs(raw_dir, exist_ok=True)

    def rel(path):
        path = str(path)
        if path.startswith(target + os.sep):
            path = path[len(target) + 1:]
        return path

    with tempfile.TemporaryDirectory(prefix="security-audit-") as tmp:
        neutral = os.path.join(tmp, "neutral")  # scanners also read config from their working folder
        os.mkdir(neutral)
        with open(os.path.join(neutral, "gitleaks.toml"), "w") as f:
            f.write("[extend]\nuseDefault = true\n")
        open(os.path.join(neutral, "osv-scanner.toml"), "w").close()
        ctx = {"target": target, "audit": audit, "tmp": tmp, "neutral": neutral, "rel": rel,
               "offline": args.offline, "timeout": args.timeout, "remote_modules": args.allow_remote_modules,
               "terraform": any(p.endswith((".tf", ".tf.json")) for p in inv["files"]),
               "manifests": [p for p in inv["files"] if p.rsplit("/", 1)[-1].lower() in DEPENDENCY_MANIFESTS],
               "raw": lambda name: os.path.join(raw_dir, name + ".json")}

        def one(name):
            binary, fn = SCANNERS[name]
            start = time.time()
            if not shutil.which(binary):
                result = {"status": "missing", "detail": binary + " is not installed"}
            else:
                try:
                    result = fn(ctx)
                except subprocess.TimeoutExpired:
                    result = {"status": "failed", "detail": "timed out after %ds" % args.timeout}
                except (OSError, ValueError, KeyError, TypeError) as e:
                    result = {"status": "failed", "detail": "%s: %s" % (type(e).__name__, e)}
            result["seconds"] = round(time.time() - start, 1)
            return name, result

        with ThreadPoolExecutor(len(only)) as pool:
            results = dict(pool.map(one, only))
    previous = load(audit, "scans.json") if os.path.isfile(os.path.join(audit, "scans.json")) else {}
    previous.update(results)
    save(os.path.join(audit, "scans.json"), previous)
    for name, r in results.items():
        count = "%d leads" % len(r["findings"]) if r["status"] == "ran" else ""
        print("%-17s %-14s %-10s %5.1fs  %s" % (name, r["status"], count, r["seconds"], show(r.get("detail", ""))))
    print("Details: " + os.path.join(audit, "scans.json"))
    if any(r["status"] in ("missing", "failed", "skipped") for r in results.values()):
        print("INCOMPLETE: name every scanner above that did not run in the report.")


# ---------- coverage ----------

def cmd_read(args):
    inv = load(args.audit)
    status = "partial" if args.partial else "skipped" if args.skip else "read"
    unknown = []
    for item in args.files:
        rel = item[len(inv["target"]) + 1:] if item.startswith(inv["target"] + os.sep) else item
        rel = rel[2:] if rel.startswith("./") else rel
        entry = inv["files"].get(rel)
        if entry is None:
            unknown.append(item)
            continue
        entry["status"], entry["note"] = status, args.partial or args.skip or ""
    save(os.path.join(args.audit, "inventory.json"), inv)
    if unknown:
        die("not in the inventory: " + ", ".join(show(u) for u in unknown))


def cmd_coverage(args):
    inv = load(args.audit)
    files = inv["files"]
    for rel, f in files.items():
        if f["status"] in ("read", "partial"):
            path = os.path.join(inv["target"], rel)
            if not os.path.isfile(path) or digest(path) != f["sha256"]:
                f["status"], f["note"] = "unread", "changed since the inventory"
    print("| Tier | Files | Read | Partial | Skipped | Unread | Lines read in full |")
    print("|---|---|---|---|---|---|---|")
    for tier in TIERS:
        group = [f for f in files.values() if f["tier"] == tier]
        n = {s: sum(f["status"] == s for f in group) for s in ("read", "partial", "skipped", "unread")}
        done = sum(f["lines"] for f in group if f["status"] == "read")
        print("| %s | %d | %d | %d | %d | %d | %d of %d |" % (
            tier, len(group), n["read"], n["partial"], n["skipped"], n["unread"], done,
            sum(f["lines"] for f in group)))
    gaps = [(p, f) for p, f in files.items() if f["tier"] in CODE_TIERS and f["status"] != "read"]
    gaps.sort(key=lambda x: (CODE_TIERS.index(x[1]["tier"]), x[0]))
    if gaps:
        print("\nNot read in full (critical and code tiers): %d" % len(gaps))
        for path, f in gaps[:args.limit]:
            print("- `%s` %s, %s%s" % (show(path), f["tier"], f["status"], ": " + show(f["note"]) if f["note"] else ""))
        if len(gaps) > args.limit:
            print("- ... %d more; raise --limit" % (len(gaps) - args.limit))
    for d in inv["excluded_dirs"]:
        print("- `%s` not inventoried: %s, %d files" % (show(d["path"]), d["reason"], d["files"]))
    for path in inv["unreadable"]:
        print("- `%s` could not be opened" % show(path))
    print("\nVerdict: " + ("PARTIAL" if gaps or inv["unreadable"] else "COMPLETE for the critical and code tiers"))
    return 1 if gaps or inv["unreadable"] else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init")
    p.add_argument("target")
    p.add_argument("--out", help="audit directory (default TARGET/audit/YYYY-MM-DD)")
    p = sub.add_parser("scan")
    p.add_argument("audit")
    p.add_argument("--offline", action="store_true", help="send nothing out; needs local databases")
    p.add_argument("--only", help="comma-separated: " + ",".join(SCANNERS))
    p.add_argument("--timeout", type=int, default=600, help="seconds per scanner")
    p.add_argument("--allow-remote-modules", action="store_true",
                   help="let Trivy fetch Terraform modules the target names (trusted targets only)")
    p = sub.add_parser("read")
    p.add_argument("audit")
    p.add_argument("files", nargs="+")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--partial", metavar="WHY")
    group.add_argument("--skip", metavar="WHY")
    p = sub.add_parser("coverage")
    p.add_argument("audit")
    p.add_argument("--limit", type=int, default=100)
    args = ap.parse_args()
    return {"init": cmd_init, "scan": cmd_scan, "read": cmd_read, "coverage": cmd_coverage}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
