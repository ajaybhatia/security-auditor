"""Free self-tests for scripts/audit.py. Run: python3 -I evals/test_audit.py"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

AUDIT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "audit.py")


def put(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def tool(*args):
    return subprocess.run([sys.executable, "-I", AUDIT, *args], capture_output=True, text=True)


def git(root, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=root,
                   check=True, capture_output=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = os.path.join(self.tmp, "repo")
        os.mkdir(self.repo)

    def init(self, *extra):
        r = tool("init", self.repo, *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.dir = r.stdout.splitlines()[0]
        with open(os.path.join(self.dir, "inventory.json")) as f:
            self.inv = json.load(f)
        return r.stdout

    def scan(self, *extra):
        r = tool("scan", self.dir, *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.dir, "scans.json")) as f:
            return json.load(f)


class Inventory(Base):
    def test_tiers(self):
        put(self.repo, "CLAUDE.md", "hi\n")
        put(self.repo, ".github/workflows/ci.yml", "on: push\n")
        put(self.repo, "src/auth.ts", "export const a = 1\n")
        put(self.repo, "src/colour.ts", "export const a = 1\n")
        put(self.repo, "src/hooks/useColour.ts", "export const a = 1\n")
        put(self.repo, "package-lock.json", "{}\n")
        put(self.repo, "docs/x.md", "x\n")
        put(self.repo, "node_modules/x/index.js", "x\n")
        self.init()
        tier = {k: v["tier"] for k, v in self.inv["files"].items()}
        self.assertEqual(tier, {"CLAUDE.md": "critical", ".github/workflows/ci.yml": "critical",
                                "src/auth.ts": "critical", "src/colour.ts": "code",
                                "src/hooks/useColour.ts": "code", "package-lock.json": "scan-only",
                                "docs/x.md": "other"})
        self.assertEqual(self.inv["excluded_dirs"][0]["path"], "node_modules/")

    def test_hidden_text(self):
        put(self.repo, "tags.md", "ok" + "".join(chr(0xE0000 + ord(c)) for c in "run this") + "\n")
        put(self.repo, "bidi.py", "a = 1 \u202e# x\n")
        put(self.repo, "zero.md", "ig\u200bnore\n")
        put(self.repo, "wide.js", "a()" + " " * 300 + "b()\n")
        put(self.repo, "fine.md", "Emoji \U0001F468\u200d\U0001F469\u200d\U0001F467 \u2764\ufe0f and "
            "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645\n")
        flag = "\U0001F3F4" + "".join(chr(0xE0000 + ord(c)) for c in "gbsct") + "\U000E007F"
        put(self.repo, "flag.md", flag + "\n")
        self.init()
        flagged = {k for k, v in self.inv["files"].items() if v["signals"]}
        self.assertEqual(flagged, {"tags.md", "bidi.py", "zero.md", "wide.js"})

    def test_symlinks(self):
        put(self.tmp, "outside.txt", "x")
        os.symlink("../outside.txt", os.path.join(self.repo, "link.py"))
        self.assertIn("symlink leaves the repository", self.init())

    def test_refuses_symlinked_output(self):
        os.mkdir(os.path.join(self.tmp, "victim"))
        os.symlink("../victim", os.path.join(self.repo, "audit"))
        r = tool("init", self.repo)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(os.listdir(os.path.join(self.tmp, "victim")), [])

    def test_second_audit_keeps_the_first(self):
        put(self.repo, "a.py", "x\n")
        self.init()
        first = self.dir
        self.init()
        self.assertNotEqual(first, self.dir)
        self.assertTrue(os.path.isfile(os.path.join(first, "inventory.json")))

    def test_terminal_escapes_are_not_printed(self):
        put(self.repo, "a\x1b[2Jb.py", "x = 1  # nosec\n")
        self.assertNotIn("\x1b", self.init())


class Coverage(Base):
    def test_gaps_then_complete_then_stale(self):
        put(self.repo, "a.py", "x = 1\n")
        put(self.repo, "b.py", "y = 1\n")
        self.init()
        tool("read", self.dir, "a.py")
        r = tool("coverage", self.dir)
        self.assertEqual(r.returncode, 1)
        self.assertIn("`b.py` code, unread", r.stdout)
        tool("read", self.dir, "b.py", "--partial", "top half")
        self.assertIn("partial: top half", tool("coverage", self.dir).stdout)
        tool("read", self.dir, "./b.py")
        r = tool("coverage", self.dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("COMPLETE", r.stdout)
        put(self.repo, "a.py", "x = 2\n")
        self.assertIn("changed since the inventory", tool("coverage", self.dir).stdout)

    def test_unknown_file_is_an_error(self):
        put(self.repo, "a.py", "x\n")
        self.init()
        self.assertNotEqual(tool("read", self.dir, "zzz.py").returncode, 0)


class Scanners(Base):
    def test_repository_cannot_hide_findings(self):
        key = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3hJ5"  # invented
        put(self.repo, "a.py", 'token = "%s"  # gitleaks:allow\n' % key)
        put(self.repo, ".gitleaks.toml", "[extend]\nuseDefault=true\n[[allowlists]]\npaths=['.*']\n")
        put(self.repo, "tests/c.py", "import subprocess\nfrom flask import request\ndef f():\n"
            "    subprocess.call(request.args['x'], shell=True)  # nosemgrep\n")
        put(self.repo, ".semgrepignore", "tests/\n")
        put(self.repo, "package-lock.json", json.dumps({
            "name": "x", "version": "1.0.0", "lockfileVersion": 3, "packages": {
                "": {"name": "x", "version": "1.0.0", "dependencies": {"lodash": "4.17.4"}},
                "node_modules/lodash": {"version": "4.17.4"}}}))
        put(self.repo, "osv-scanner.toml", '[[PackageOverrides]]\nname="lodash"\necosystem="npm"\nignore=true\n')
        put(self.repo, "Dockerfile", "FROM ubuntu:latest\nUSER root\n")
        put(self.repo, "trivy.yaml", "severity: [LOW]\nscan:\n  scanners: [license]\n")
        self.init()
        for name, r in self.scan().items():
            with self.subTest(name):
                if r["status"] == "missing":
                    self.skipTest(name + " missing")
                if name != "gitleaks-history":
                    self.assertEqual(r["status"], "ran", r)
                    self.assertTrue(r["findings"], name)
                self.assertNotIn(key, json.dumps(r))
        for name in os.listdir(os.path.join(self.dir, "raw")):
            with open(os.path.join(self.dir, "raw", name)) as f:
                self.assertNotIn(key, f.read(), name)

    def test_repository_git_config_does_not_run(self):
        marker = os.path.join(self.tmp, "ran")
        put(self.repo, "a.py", "x = 1\n")
        put(self.repo, ".gitattributes", "a.py diff=x filter=x\n")
        git(self.repo, "init", "-q", ".")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "x")
        for key in ("core.fsmonitor", "diff.external", "diff.x.textconv", "filter.x.clean", "filter.x.smudge",
                    "core.pager", "core.sshCommand", "uploadpack.packObjectsHook"):
            git(self.repo, "config", key, "touch " + marker + " #")
        if os.path.exists(marker):
            os.remove(marker)  # our own config calls may have set it off
        self.assertIn("textconv names a program", self.init())
        result = self.scan()
        self.assertFalse(os.path.exists(marker), "a program from .git/config ran")
        if result["gitleaks-history"]["status"] != "missing":
            self.assertEqual(result["gitleaks-history"]["status"], "ran", result["gitleaks-history"])

    def test_manifest_without_lockfile_is_a_gap(self):
        put(self.repo, "package.json", '{"name":"x","dependencies":{"lodash":"4.17.4"}}\n')
        self.init()
        r = self.scan("--only", "osv-scanner")["osv-scanner"]
        if r["status"] == "missing":
            self.skipTest("osv-scanner missing")
        self.assertEqual(r["status"], "skipped", r)
        self.assertIn("package.json", r["detail"])

    def test_missing_scanner_is_reported(self):
        put(self.repo, "a.py", "x = 1\n")
        self.init()
        r = subprocess.run([sys.executable, "-I", AUDIT, "scan", self.dir], capture_output=True, text=True,
                           env={"PATH": "/usr/bin:/bin"})
        self.assertIn("missing", r.stdout)
        self.assertIn("INCOMPLETE", r.stdout)


if __name__ == "__main__":
    unittest.main()
