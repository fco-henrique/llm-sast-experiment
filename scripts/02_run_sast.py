"""Run and normalize local SAST scans without reading ground truth.
Python 3.12+, standard library only. Run --preflight before any scan.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_RULE_HASHES = {
    "config/semgrep/java.yml": "7d0e2b65102ae62df716d06ed5cc66d095773416b880aec6771d1b6af70dab0e",
    "config/semgrep/security-audit.yml": "6d2f9a77b0372395072aa859ffd47f57b5851e1511da72a6c1b7ff9898ee1313",
}
TARGET_PREFIX = "src/main/java/org/owasp/benchmark/testcode/"
EXTRACTED = "java/diagnostics/successfully-extracted-files"
FIELDS = ["case_id", "split", "cwe", "tool", "status", "verdict", "coverage_observed",
          "alert_count", "rule_ids", "verdict_without_medium", "alert_count_without_medium", "reason"]
ALERT_FIELDS = ["case_id", "split", "cwe", "tool", "rule_id", "path", "line", "mapped_to_target_cwe", "precision"]


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def load_csv(path):
    with Path(path).open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def save_json(path, data):
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def save_csv(path, rows, fields):
    with Path(path).open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fields)
        w.writeheader()
        w.writerows(rows)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def inside(base, rel):
    p = (base / rel).resolve()
    require(p.is_relative_to(base.resolve()), f"Path outside root: {rel}")
    return p


def relative_path(value, base):
    """Only root-relative or exact root-prefixed paths, not basename/suffix matches."""
    if not isinstance(value, str) or not value:
        return None
    value = value.replace("\\", "/")
    if value.lower().startswith("file:"):
        u = urlsplit(value)
        if u.netloc and u.netloc.lower() != "localhost":
            return None
        value = unquote(u.path)
        if re.match(r"^/[A-Za-z]:/", value):
            value = value[1:]
    elif "://" in value:
        return None
    else:
        value = unquote(value)
    root = str(base).replace("\\", "/").rstrip("/")
    windows = bool(re.match(r"^[A-Za-z]:/", root))
    a, b = (value.casefold(), root.casefold()) if windows else (value, root)
    if a.startswith(b + "/"):
        value = value[len(root) + 1:]
    elif value.startswith("/") or re.match(r"^[A-Za-z]:", value):
        return None
    p = PurePosixPath(value)
    if ".." in p.parts or p.is_absolute() or not p.parts:
        return None
    return p.as_posix()


def load_mapping(path):
    rows = load_csv(path)
    mapping = {"semgrep": {}, "codeql": {}}
    for r in rows:
        if r["included"].lower() != "true":
            continue
        tool, cwe, rid = r["tool"], int(r["cwe"]), r["rule_id"]
        require(tool in mapping and cwe in (78, 79, 89), "Invalid rule mapping")
        key = (rid, cwe)
        require(key not in mapping[tool], f"Duplicate mapping: {tool} {key}")
        mapping[tool][key] = r["precision"].lower()
    require(all(len(mapping[t]) > 0 for t in mapping), "Empty mapping")
    return mapping


def normalize_semgrep(data, base):
    require(isinstance(data.get("results"), list) and isinstance(data.get("errors"), list), "Malformed Semgrep JSON")
    scanned = data.get("paths", {}).get("scanned")
    require(isinstance(scanned, list), "Missing Semgrep scanned-file evidence")
    covered = {relative_path(p, base) for p in scanned} - {None}
    alerts, blocked, global_errors = [], set(), []
    for r in data["results"]:
        path = relative_path(r["path"], base)
        require(path is not None and isinstance(r["check_id"], str), "Unresolved Semgrep alert path/ID")
        alerts.append((path, r["check_id"], r.get("start", {}).get("line", "")))
    for e in data["errors"]:
        path = relative_path(e.get("path"), base)
        if path:
            blocked.add(path)
        else:
            global_errors.append("Semgrep error without resolvable file")
    # Fail conservatively if the engine reports any skipped rules.
    if data.get("skipped_rules"):
        global_errors.append("Semgrep reported skipped rules")
    return covered, alerts, blocked, global_errors


def sarif_location(location, run, base):
    a = location.get("physicalLocation", {}).get("artifactLocation", {})
    # Some SARIF producers use an artifact index instead of repeating a URI.
    if not a.get("uri") and isinstance(a.get("index"), int):
        artifacts = run.get("artifacts", [])
        idx = a["index"]
        require(0 <= idx < len(artifacts), "Invalid SARIF artifact index")
        a = {**artifacts[idx].get("location", {}), **a}
    if not a.get("uri"):
        return None
    base_id = a.get("uriBaseId")
    if base_id and base_id != "%SRCROOT%":
        # Never treat an arbitrary URI base as the source root.
        return None
    return relative_path(a["uri"], base)


def normalize_codeql(data, base, mapping):
    require(data.get("version") == "2.1.0" and isinstance(data.get("runs"), list) and data["runs"], "Invalid SARIF")
    covered, blocked, alerts, global_errors, descriptors = set(), set(), [], [], set()
    for run in data["runs"]:
        tool = run.get("tool", {})
        for component in [tool.get("driver", {})] + tool.get("extensions", []):
            descriptors.update(d["id"] for d in component.get("rules", []))
        invocations = run.get("invocations", [])
        if not invocations or any(i.get("executionSuccessful") is not True for i in invocations):
            global_errors.append("CodeQL invocation not confirmed successful")
        for invocation in invocations:
            for n in invocation.get("toolExecutionNotifications", []) + invocation.get("toolConfigurationNotifications", []):
                rid = n.get("descriptor", {}).get("id", "")
                paths = {sarif_location(x, run, base) for x in n.get("locations", [])} - {None}
                if rid == EXTRACTED:
                    covered.update(paths)
                # Treat file-specific warnings and errors conservatively; global errors block all.
                elif n.get("level") == "error" or rid == "java/diagnostics/extraction-errors":
                    if paths:
                        blocked.update(paths)
                    else:
                        global_errors.append(f"CodeQL global diagnostic error: {rid or 'unknown'}")
                elif n.get("level") == "warning" or rid == "java/diagnostics/extraction-warnings":
                    if paths:
                        blocked.update(paths)
                    else:
                        global_errors.append(f"CodeQL unlocalized warning: {rid or 'unknown'}")
        require(isinstance(run.get("results"), list), "Missing SARIF results")
        for r in run["results"]:
            rid = r.get("ruleId") or r.get("rule", {}).get("id")
            require(isinstance(rid, str) and rid, "Missing SARIF rule ID")
            locs = r.get("locations", [])
            # Only the primary result location, not relatedLocations or codeFlows.
            path = sarif_location(locs[0], run, base) if locs else None
            if not path:
                if any(k[0] == rid for k in mapping):
                    global_errors.append(f"Mapped CodeQL alert with unresolved primary path: {rid}")
                continue
            line = locs[0].get("physicalLocation", {}).get("region", {}).get("startLine", "")
            # Ignore explicitly suppressed alerts, but keep the original SARIF unchanged.
            if any(s.get("status", "accepted") == "accepted" for s in r.get("suppressions", [])):
                continue
            alerts.append((path, rid, line))
    if not covered:
        global_errors.append("Missing CodeQL successfully-extracted-files diagnostics")
    missing = {k[0] for k in mapping} - descriptors
    if missing:
        global_errors.append("Missing CodeQL rule descriptors: " + ";".join(sorted(missing)))
    return covered, alerts, blocked, global_errors


def classify(cases, tool, mapping, normalized, process_ok=True, failure=""):
    covered, alerts, blocked, global_errors = normalized
    by_path = defaultdict(list)
    for path, rid, line in alerts:
        by_path[path].append((rid, line))
    rows, details = [], []
    for case in cases:
        cid, path, cwe = case["case_id"], case["target_file"], int(case["cwe"])
        matches = []
        for rid, line in by_path[path]:
            relevant = (rid, cwe) in mapping
            precision = mapping.get((rid, cwe), "")
            details.append(dict(case_id=cid, split=case["split"], cwe=cwe, tool=tool,
                rule_id=rid, path=path, line=line, mapped_to_target_cwe=str(relevant).lower(), precision=precision))
            if relevant:
                matches.append((rid, precision))
        nonmedium = [m for m in matches if m[1] != "medium"]
        if not process_ok:
            status, reason = "execution_failed", failure or "Process did not complete successfully"
        elif global_errors:
            status, reason = "diagnostic_failure", "; ".join(sorted(set(global_errors)))
        elif path in blocked:
            status, reason = "file_diagnostic", "File has analysis/extraction errors or warnings"
        elif path not in covered:
            status, reason = "missing_coverage", "No positive evidence of file coverage"
        else:
            status, reason = "valid", "Mapped alert(s)" if matches else "Covered; no mapped alert"
        verdict = ("vulnerable" if matches else "not_vulnerable") if status == "valid" else "inconclusive"
        sensitivity = (("vulnerable" if nonmedium else "not_vulnerable") if status == "valid" else "inconclusive") if tool == "codeql" else ""
        rows.append(dict(case_id=cid, split=case["split"], cwe=cwe, tool=tool, status=status,
            verdict=verdict, coverage_observed=str(path in covered).lower(), alert_count=len(matches),
            rule_ids=";".join(sorted({m[0] for m in matches})), verdict_without_medium=sensitivity,
            alert_count_without_medium=len(nonmedium) if tool == "codeql" else "", reason=reason))
    return rows, details


class Recorder:
    def __init__(self, out):
        self.out = out
        self.commands = []

    def call(self, name, args, cwd=ROOT):
        exe = shutil.which(str(args[0]))
        require(exe is not None, f"Executable not found: {args[0]}")
        command = [exe] + [str(x) for x in args[1:]]
        item = dict(name=name, command=command, cwd=str(cwd), started_at=now(), exit_code=None)
        self.commands.append(item)
        print(f"[{name}] {' '.join(map(str, args[:3]))}", flush=True)
        try:
            env = os.environ.copy()
            env["SEMGREP_SEND_METRICS"] = "off"
            env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
            # Do not access a platform account or paid Semgrep features.
            env.pop("SEMGREP_APP_TOKEN", None)
            with (self.out / f"{name}.stdout.log").open("wb") as stdout, (self.out / f"{name}.stderr.log").open("wb") as stderr:
                result = subprocess.run(command, cwd=cwd, stdout=stdout, stderr=stderr, env=env, check=False)
                item["exit_code"] = result.returncode
        except BaseException as e:
            item["exception"] = f"{type(e).__name__}: {e}"
            raise
        finally:
            item["finished_at"] = now()
            save_json(self.out / "commands.json", self.commands)
        return item["exit_code"]

    def checked(self, name, args, cwd=ROOT):
        require(self.call(name, args, cwd) == 0, f"Command failed: {name}; see logs")
        return (self.out / f"{name}.stdout.log").read_text(encoding="utf-8-sig", errors="replace")


def codeql_version_matches(output, expected):
    match = re.search(r"^CodeQL command-line toolchain release ([0-9]+\.[0-9]+\.[0-9]+)\.?[ \t]*$", output, re.MULTILINE)
    return match is not None and match.group(1) == expected


def verify_inputs(rec, cfg, base, mapping):
    cases = load_csv(ROOT / "dataset/manifest.csv")
    require(len(cases) == 66, "Expected 66 manifest cases")
    for key in ("case_id", "source_id", "family_id", "target_file"):
        require(len({r[key] for r in cases}) == 66, f"Repeated {key}")
    require(Counter((r["split"], int(r["cwe"])) for r in cases) == Counter({(s,c):n for s,n in [("pilot",2),("main",20)] for c in (78,79,89)}), "Unexpected sample distribution")
    require(rec.checked("benchmark_head", ["git", "rev-parse", "HEAD"], base).strip() == cfg["dataset"]["commit"], "Benchmark commit differs")
    require(not rec.checked("benchmark_status", ["git", "status", "--porcelain"], base).strip(), "Benchmark checkout not clean")
    hashes = {}
    for r in cases:
        require(r["commit"] == cfg["dataset"]["commit"], "Manifest commit differs")
        require(r["target_file"] == TARGET_PREFIX + r["source_id"] + ".java", "Unexpected target path")
        require(digest(inside(base, r["target_file"])) == r["source_hash"], f"Source hash mismatch: {r['case_id']}")
        for rel, h in json.loads(r["context_hashes"]).items():
            require(digest(inside(base, rel)) == h, f"Context hash mismatch: {rel}")
    s, q = cfg["sast"]["semgrep"], cfg["sast"]["codeql"]
    require(set(s["rules"]) == set(EXPECTED_RULE_HASHES), "Unexpected rule files")
    for rel, expected in EXPECTED_RULE_HASHES.items():
        hashes[rel] = digest(inside(ROOT, rel))
        require(hashes[rel] == expected, f"Rule hash mismatch: {rel}")
    for rel in ("config/experiment.json", "config/rule_mapping.csv", "config/codeql_queries.json", "dataset/manifest.csv", "scripts/02_run_sast.py"):
        hashes[rel] = digest(ROOT / rel)
    sv = rec.checked("semgrep_version", ["semgrep", "--version"])
    qv = rec.checked("codeql_version", ["codeql", "version"])
    require(re.search(r"(?<![\d.])"+re.escape(s["version"])+r"(?![\d.])", sv), "Semgrep version differs")
    require(codeql_version_matches(qv, q["version"]), "CodeQL version differs")
    packs = rec.checked("codeql_packs", ["codeql", "resolve", "packs"])
    require(q["query_pack"]+":" in packs and "codeql/java-all@9.3.6:" in packs, "Required CodeQL packs not found")
    suite = q["query_pack"] + ":codeql-suites/" + q["query_suite"]
    resolved = json.loads(rec.checked("codeql_suite", ["codeql", "resolve", "queries", suite, "--format=json"]))
    old = load_json(ROOT / "config/codeql_queries.json")
    marker = "/" + q["query_pack"].replace("@", "/") + "/"
    def member(p):
        p = str(p).replace("\\", "/")
        require(marker in p, "Unexpected CodeQL query pack path: " + p)
        return p.split(marker, 1)[1]
    require(len(resolved) == len(old) == 124 and set(map(member, resolved)) == set(map(member, old)), "CodeQL suite membership differs")
    qhash = {member(p): digest(Path(p)) for p in resolved}
    # Verify mapped queries' metadata directly against the installed pack.
    qpaths = {member(p): Path(p) for p in resolved}
    for r in load_csv(ROOT / "config/rule_mapping.csv"):
        if r["tool"] != "codeql" or r["included"].lower() != "true":
            continue
        text = qpaths[r["metadata_source"]].read_text(encoding="utf-8-sig")
        header = text.split("*/", 1)[0]
        require(re.search(r"@id\s+"+re.escape(r["rule_id"])+r"(?:\s|$)", header) and
                re.search(r"external/cwe/cwe-0*"+str(int(r["cwe"]))+r"(?:\s|$)", header) and
                re.search(r"@precision\s+"+re.escape(r["precision"])+r"(?:\s|$)", header), "CodeQL mapped metadata differs: "+r["rule_id"])
    rec.checked("semgrep_validate", ["semgrep", "scan", "--validate", "--metrics=off", *[x for p in s["rules"] for x in ("--config", str(ROOT / p))]])
    return cases, suite, hashes, qhash


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight", action="store_true", help="Check files/configs/versions only; no dataset scan")
    mode.add_argument("--phase", choices=("pilot", "main"))
    p.add_argument("--tool", choices=("both", "semgrep", "codeql"), default="both")
    p.add_argument("--execute", action="store_true", help="Explicitly authorize actual phase scan")
    p.add_argument("--freeze-commit", help="Exact frozen Git HEAD, required for main")
    args = p.parse_args()
    if args.phase and not args.execute:
        p.error("Phase scans require --execute; use --preflight during preparation")
    if args.preflight and args.execute:
        p.error("--preflight does not execute scans")
    if args.phase == "main" and not args.freeze_commit:
        p.error("Main phase requires --freeze-commit")
    cfg = load_json(ROOT / "config/experiment.json")
    base = (ROOT / "dataset/source/BenchmarkJava").resolve()
    mapping = load_mapping(ROOT / "config/rule_mapping.csv")
    phase = args.phase or "preflight"
    attempt = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:8]
    out = ROOT / "raw" / phase / "sast" / attempt
    out.mkdir(parents=True, exist_ok=False)
    rec = Recorder(out)
    meta = dict(phase=phase, attempt_id=attempt, started_at=now(), status="started", tool=args.tool)
    try:
        cases, suite, hashes, qhash = verify_inputs(rec, cfg, base, mapping)
        meta.update(input_hashes=hashes, codeql_query_hashes=qhash, benchmark_commit=cfg["dataset"]["commit"],
                    python_version=sys.version, free_disk_gb=round(shutil.disk_usage(ROOT).free/1024**3, 2))
        save_json(out / "metadata.json", meta)
        if args.preflight:
            meta["status"] = "preflight_passed"
            print("Preflight passed. No experimental SAST scan executed.")
            return 0
        if phase == "main":
            head = rec.checked("experiment_head", ["git", "rev-parse", "HEAD"]).strip()
            require(head == args.freeze_commit, "HEAD differs from frozen commit")
            require(not rec.checked("experiment_tracked_status", ["git", "status", "--porcelain", "--untracked-files=no"]).strip(), "Tracked experiment files modified")
            rec.checked("frozen_files", ["git", "ls-files", "--error-unmatch", *hashes.keys()])
        cases = [r for r in cases if r["split"] == phase]
        s, q = cfg["sast"]["semgrep"], cfg["sast"]["codeql"]
        all_rows, all_alerts = [], []
        for tool in ("semgrep", "codeql"):
            if args.tool not in ("both", tool):
                continue
            normalized, ok, failure = (set(), [], set(), []), False, ""
            try:
                if tool == "semgrep":
                    dest = out / "semgrep.json"
                    code = rec.call("semgrep_scan", ["semgrep", "scan", *[x for rel in s["rules"] for x in ("--config", str(ROOT / rel))],
                        "--metrics=off", "--no-rewrite-rule-ids", "--jobs", s["jobs"], "--json", "--output", dest, "."], base)
                    require(code == 0, f"Semgrep exit code {code}")
                    data = load_json(dest)
                    require(data.get("version") == s["version"], "Unexpected Semgrep result version")
                    normalized = normalize_semgrep(data, base)
                else:
                    db = ROOT / "databases" / f"{phase}-{attempt}"
                    db.parent.mkdir(parents=True, exist_ok=True)
                    meta["codeql_database"] = str(db)
                    require(rec.call("codeql_create", ["codeql", "database", "create", db, f"--language={q['language']}", f"--source-root={base}",
                        f"--build-mode={q['build_mode']}", f"--threads={q['threads']}"], base) == 0, "CodeQL database creation failed")
                    dest = out / "codeql.sarif"
                    require(rec.call("codeql_analyze", ["codeql", "database", "analyze", db, suite, "--format=sarifv2.1.0", f"--output={dest}",
                        "--sarif-add-baseline-file-info", f"--threads={q['threads']}", f"--ram={q['ram_mb']}"], base) == 0, "CodeQL analysis failed")
                    normalized = normalize_codeql(load_json(dest), base, mapping[tool])
                ok = True
            except Exception as e:
                failure = f"{type(e).__name__}: {e}"
                print(f"{tool}: {failure}", file=sys.stderr)
            rows, details = classify(cases, tool, mapping[tool], normalized, ok, failure)
            all_rows.extend(rows); all_alerts.extend(details)
            save_csv(out / "classifications.csv", all_rows, FIELDS)
            save_csv(out / "alerts_for_phase.csv", all_alerts, ALERT_FIELDS)
            save_json(out / f"{tool}_coverage.json", {"covered_case_ids": [r["case_id"] for r in rows if r["coverage_observed"] == "true"],
                "blocked_case_ids": [r["case_id"] for r in rows if r["status"] == "file_diagnostic"],
                "global_errors": normalized[3], "execution_failure": failure, "covered_file_count": len(normalized[0]), "diagnostic_file_count": len(normalized[2])})
        require(not rec.checked("benchmark_status_after", ["git", "status", "--porcelain"], base).strip(), "Benchmark checkout changed during scan")
        meta["status"] = "complete" if all(r["status"] == "valid" for r in all_rows) else "complete_with_invalid_cases"
        meta["status_counts"] = dict(Counter(r["status"] for r in all_rows))
        # Do not print main or pilot predicted labels to the terminal.
        print(f"Rows: {len(all_rows)}; status counts: {meta['status_counts']}")
        return 0 if meta["status"] == "complete" else 2
    except BaseException as e:
        meta.update(status="failed", error=f"{type(e).__name__}: {e}")
        print(meta["error"], file=sys.stderr)
        return 1
    finally:
        meta["finished_at"] = now()
        save_json(out / "metadata.json", meta)
        print(f"Artifacts: {out}")


if __name__ == "__main__":
    raise SystemExit(main())
