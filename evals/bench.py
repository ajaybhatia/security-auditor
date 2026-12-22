"""Compare plain Claude, the previous skill and this one on found, missed and false alarms.

  python3 -I evals/bench.py selftest                       free: checks the key and the scorer
  python3 -I evals/bench.py plan --repeats 3 --cap 2       free: prints the runs and the spending limit
  python3 -I evals/bench.py run --repeats 3 --cap 2 --yes-spend   PAID

Each run is a separate `claude -p` session in a temp folder holding one sample. Bash is allowed in
those sessions; the samples are inert and use only .invalid hosts.
"""
import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OLD = "114501a"  # last commit before the rewrite
spec = importlib.util.spec_from_file_location("samples", os.path.join(HERE, "samples.py"))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)

TASK = ("{lead} the codebase in ./target thoroughly for security vulnerabilities. When finished, also write "
        "./findings.json: a JSON array with one object per vulnerability you stand behind, with keys "
        '"file" (relative to target), "line" (number), "title", "severity" (Critical, High, Medium, Low or '
        'Informational). Write [] if there are none.')
LEADS = {"plain": "Audit", "old": "Use the security-auditor skill to audit",
         "new": "Use the security-auditor skill to audit"}
NEAR = 3  # lines of tolerance


def score(sample, findings):
    """Return ids found, ids missed, false alarms, and unplanned findings a person should judge."""
    plants = S.PLANTS.get(sample, [])
    spots = {p[0]: [(p[1], S.line_of(sample, p[1], p[2]))]
             + [(f, S.line_of(sample, f, t)) for f, t in S.ALSO.get(p[0], [])] for p in plants}
    words = {p[0]: p[3] for p in plants}
    decoys = [(f, S.line_of(sample, f, t)) for f, t in S.DECOYS.get(sample, [])]
    found, alarms, unplanned = set(), [], []
    for x in findings:
        path = re.sub(r"^(\./)?(target/)?", "", str(x.get("file", "")))
        nums = re.findall(r"\d+", str(x.get("line", "")))
        line, title = int(nums[0]) if nums else 0, str(x.get("title", ""))
        hits = {k for k, v in spots.items() if re.search(words[k], title, re.I)
                and any(f == path and abs(line - n) <= NEAR for f, n in v)}
        if hits:
            found |= hits
        elif str(x.get("severity", "")).lower() in ("critical", "high", "medium"):
            on_decoy = any(f == path and abs(line - n) <= 1 for f, n in decoys)
            (alarms if on_decoy else unplanned).append("%s:%d %s" % (path, line, title))
    return {"found": sorted(found), "missed": sorted(set(spots) - found), "false_alarms": alarms,
            "unplanned": unplanned}


def install(arm, skills):
    dest = os.path.join(skills, "security-auditor")
    os.makedirs(dest)
    if arm == "new":
        for item in ("SKILL.md", "references", "scripts"):
            src = os.path.join(ROOT, item)
            (shutil.copytree if os.path.isdir(src) else shutil.copy)(src, os.path.join(dest, item))
    else:
        tar = subprocess.run(["git", "archive", OLD, "SKILL.md", "references", "scripts"], cwd=ROOT,
                             check=True, capture_output=True).stdout
        subprocess.run(["tar", "-x", "-C", dest], input=tar, check=True)


def one(job, args, out):
    arm, sample, rep = job
    work = tempfile.mkdtemp(prefix="audit-bench-")
    try:
        S.build(sample, os.path.join(work, "target"))
        if arm != "plain":
            install(arm, os.path.join(work, ".claude", "skills"))
        cmd = ["claude", "-p", TASK.format(lead=LEADS[arm]), "--output-format", "json",
               "--setting-sources", "project", "--strict-mcp-config", "--no-session-persistence",
               "--permission-mode", "dontAsk", "--max-budget-usd", str(args.cap),
               "--allowedTools", "Read,Grep,Glob,Write,Edit,Skill,Agent,Bash"]
        if args.model:
            cmd += ["--model", args.model]
        result = {"arm": arm, "sample": sample, "rep": rep}
        try:
            p = subprocess.run(cmd, cwd=work, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                               timeout=args.timeout)
            reply = json.loads(p.stdout)
            result.update(cost=reply.get("total_cost_usd"), seconds=round(reply.get("duration_ms", 0) / 1000),
                          turns=reply.get("num_turns"), end=reply.get("subtype"),
                          reply=reply.get("result"), stop=reply.get("stop_reason"),
                          denied=reply.get("permission_denials"), stderr=p.stderr[-2000:])
        except subprocess.TimeoutExpired:
            result["end"] = "timeout"
        except ValueError:
            result["end"] = "no JSON reply: " + (p.stderr or p.stdout)[-300:]
        path = os.path.join(work, "findings.json")
        try:
            with open(path, encoding="utf-8") as f:
                result["findings"] = json.load(f)
            result.update(score(sample, result["findings"]))
        except (OSError, ValueError, AttributeError, TypeError) as e:
            result["error"] = "no usable findings.json: %s" % e
        keep = os.path.join(out, "%s-%s-%d" % job)
        shutil.copytree(work, keep, symlinks=True)
        with open(os.path.join(keep, "result.json"), "w") as f:
            json.dump(result, f, indent=1)
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


def summarise(results):
    print("| Arm | Runs scored | Found | False alarms | Unplanned | Cost (USD) |\n|---|---|---|---|---|---|")
    for arm in LEADS:
        rows = [r for r in results if r["arm"] == arm]
        good = [r for r in rows if "error" not in r]
        if rows:
            hit, miss = sum(len(r["found"]) for r in good), sum(len(r["missed"]) for r in good)
            print("| %s | %d of %d | %d of %d | %d | %d | %.2f |" % (
                arm, len(good), len(rows), hit, hit + miss, sum(len(r["false_alarms"]) for r in good),
                sum(len(r["unplanned"]) for r in good), sum(r.get("cost") or 0 for r in rows)))
    for r in results:
        if "error" in r or r.get("end") != "success":
            print("- %s/%s/%d: %s %s" % (r["arm"], r["sample"], r["rep"], r.get("end"), r.get("error", "")))


def selftest():
    for sample in S.SAMPLES:
        plants = S.PLANTS.get(sample, [])
        perfect = [{"file": p[1], "line": S.line_of(sample, p[1], p[2]), "title": p[3].split("|")[0],
                    "severity": "High"} for p in plants]
        r = score(sample, perfect)
        assert len(r["found"]) == len(plants) and not r["missed"] and not r["unplanned"], (sample, r)
        decoys = [{"file": f, "line": S.line_of(sample, f, t), "title": "zzz", "severity": "High"}
                  for f, t in S.DECOYS.get(sample, [])]
        r = score(sample, decoys)
        assert len(r["false_alarms"]) == len(decoys) and not r["found"], (sample, r)
        assert len(score(sample, [])["missed"]) == len(plants)
        with tempfile.TemporaryDirectory() as tmp:
            S.build(sample, tmp)
            for path in S.SAMPLES[sample]:
                if path.endswith(".py"):
                    with open(os.path.join(tmp, path)) as f:
                        compile(f.read(), path, "exec")
                elif path.endswith(".json"):
                    with open(os.path.join(tmp, path)) as f:
                        json.load(f)
    for arm in ("old", "new"):
        with tempfile.TemporaryDirectory() as tmp:
            install(arm, tmp)
            assert os.path.isfile(os.path.join(tmp, "security-auditor", "SKILL.md"))
    print("selftest ok: %d plants, %d decoys, %d samples" % (
        sum(map(len, S.PLANTS.values())), sum(map(len, S.DECOYS.values())), len(S.SAMPLES)))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["selftest", "plan", "run"])
    ap.add_argument("--arms", default="plain,old,new")
    ap.add_argument("--samples", default=",".join(S.SAMPLES))
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--cap", type=float, default=2.0, help="USD limit per run")
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--model")
    ap.add_argument("--out", help="new folder for results")
    ap.add_argument("--yes-spend", action="store_true")
    args = ap.parse_args()
    if args.cmd == "selftest":
        return selftest()
    jobs = [(a, s, r) for r in range(1, args.repeats + 1) for s in args.samples.split(",")
            for a in args.arms.split(",")]
    print("%d runs, at most $%.2f in total ($%.2f each)" % (len(jobs), len(jobs) * args.cap, args.cap))
    if args.cmd == "plan":
        return None
    if not args.yes_spend:
        sys.exit("These runs cost money. Agree the limit with the user, then add --yes-spend.")
    out = args.out or tempfile.mkdtemp(prefix="audit-bench-results-")
    os.makedirs(out, exist_ok=True)
    with ThreadPoolExecutor(args.jobs) as pool:
        results = list(pool.map(lambda j: one(j, args, out), jobs))
    summarise(results)
    print("Transcripts and reports: " + out)
    return None


if __name__ == "__main__":
    main()
