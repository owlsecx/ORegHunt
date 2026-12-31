from __future__ import annotations

from .save_export import write_private
import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional

from .artifacts import list_artifacts, none_found, run_all_artifacts, run_artifact
from .colours import set_no_color
from .config import CONFIG, CONFIG_PROBLEMS
from .demo import run_demo
from .hive_detect import hive_summary
from .identity import __version__, __website__
from .regf_parser import HiveError, load_hive
from .render import cell, render_artifacts_txt, render_findings_csv, render_findings_html, render_findings_json, render_findings_md, render_findings_sarif, render_findings_txt, render_info, render_key_dump, render_timeline_txt, render_tree
from .rules import build_timeline, list_rules, run_audit
from .severity import SEVERITIES, _SEV_RANK, sev_at_least
from .timeutil import parse_user_date

_EPILOG = """examples:
  ORegHunt --hive SYSTEM --audit
  ORegHunt --hive SOFTWARE --artifact autoruns -f json -o run.json
  ORegHunt --hive NTUSER.DAT --timeline --limit 100
  ORegHunt --hive SAM --artifact sam --format csv
  ORegHunt --hive SYSTEM --audit -o report.html
  ORegHunt --demo
  ORegHunt --list-artifacts

exit codes: 0 fine · 1 error · 2 --fail-on reached or wrong option · 3 self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            write_private(p, text)
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _fail_on_hit(findings: List[Dict[str, str]], floor: str) -> bool:
    if not floor or floor not in _SEV_RANK:
        return False
    return any(sev_at_least(f["severity"], floor) for f in findings)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ORegHunt",
        description="Offline Windows registry hive forensic parser & auditor (OWL / owlsec.org)",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--hive", "-H", metavar="FILE", help="path to a raw regf hive file")
    parser.add_argument("--tree", action="store_true", help="print key tree")
    parser.add_argument("--depth", type=int, default=None, help="tree depth (default from config)")
    parser.add_argument("--values", action="store_true", help="include values in tree")
    parser.add_argument("--key", "-k", metavar="PATH", help="dump one key by path")
    parser.add_argument("--artifact", "-a", metavar="NAME", help="extract a named artifact")
    parser.add_argument("--audit", action="store_true", help="full forensic audit")
    parser.add_argument("--timeline", action="store_true", help="key last-write timeline")
    parser.add_argument("--limit", type=int, default=None, help="max timeline / tree rows")
    parser.add_argument("--since", metavar="DATE", help="timeline lower bound YYYY-MM-DD")
    parser.add_argument("--until", metavar="DATE", help="timeline upper bound YYYY-MM-DD")
    parser.add_argument("--filter", metavar="SUBSTR", default="", help="timeline path filter")
    parser.add_argument("--info", action="store_true", help="hive header / cell scan")
    parser.add_argument("--deleted", action="store_true", help="scan free cells for deleted nk")
    parser.add_argument("--min-severity", metavar="SEV", default=None,
                        choices=SEVERITIES, help="severity floor for audit output")
    parser.add_argument("--fail-on", metavar="SEV", default=None, choices=SEVERITIES,
                        help="exit 2 if any finding ≥ SEV")
    parser.add_argument("--format", "-f", choices=["txt", "md", "json", "csv", "sarif", "html"],
                        default=None, help="output format (default: from the name of -o, else txt)")
    parser.add_argument("-o", "--output", metavar="FILE", help="write output to file")
    parser.add_argument("--list-artifacts", action="store_true", help="list artifact extractors")
    parser.add_argument("--list-rules", action="store_true", help="list audit rules")
    parser.add_argument("--demo", action="store_true", help="synthetic-hive self-test")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"ORegHunt {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.list_artifacts:
        for n, d in list_artifacts():
            print(f"{n:<14}  {d}")
        return 0
    if args.list_rules:
        for n, d in list_rules():
            print(f"{n:<6}  {d}")
        return 0
    if args.demo:
        return run_demo()

    if not args.hive:
        parser.error("--hive FILE is required (or use --demo / --list-artifacts / --list-rules)")

    for name, value in (("--depth", args.depth), ("--limit", args.limit)):
        if value is not None and value < 1:
            parser.error(f"{name} must be 1 or more")
    try:
        since, until = parse_user_date(args.since or ""), parse_user_date(args.until or "", end=True)
    except ValueError as e:
        parser.error(str(e))
    if (args.since or args.until or args.filter) and not args.timeline:
        parser.error("--since, --until and --filter belong to --timeline")
    fmt = args.format or {".md": "md", ".json": "json", ".csv": "csv", ".sarif": "sarif", ".html": "html", ".htm": "html"}.get(
        Path(args.output or "").suffix.lower(), "txt")

    views = [n for n in ("info", "tree", "key", "artifact", "timeline", "deleted", "audit") if getattr(args, n)]
    if not views:
        views = ["info", "audit"]
    if args.fail_on and "audit" not in views:
        views.append("audit")
    if views == ["info", "audit"] and (fmt != "txt" or args.output):
        views = ["audit"]                       # the report begins with the same facts
    able = {"audit": ("txt", "md", "json", "csv", "sarif", "html"), "tree": ("txt",), "key": ("txt",), "info": ("txt", "json")}
    for v in views:
        if fmt not in able.get(v, ("txt", "json", "csv")):
            parser.error(f"--{v} cannot be written as {fmt}")
    if len(views) > 1 and fmt != "txt":
        parser.error(f"{fmt} holds one view, not --{' and --'.join(views)}")
    for problem in CONFIG_PROBLEMS:
        print(f"[!] {problem}", file=sys.stderr)

    try:
        hive = load_hive(args.hive)
        summary = hive_summary(hive)
    except HiveError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1
    parts: List[str] = []
    reached = False
    for v in views:
        if v == "info":
            parts.append(json.dumps(summary, indent=2) if fmt == "json" else render_info(summary))
        elif v == "tree":
            parts.append(render_tree(hive, max_depth=args.depth or CONFIG["tree_depth"], max_keys=args.limit or CONFIG["tree_max_keys"], show_values=args.values))
        elif v == "key":
            k = hive.open(args.key)
            if k is None:
                print(f"[ERROR] key not found: {args.key}", file=sys.stderr)
                return 1
            parts.append(render_key_dump(k))
        elif v == "artifact":
            try:
                rows = run_artifact(hive, args.artifact)
            except ValueError as e:
                print(f"[ERROR] {e}", file=sys.stderr)
                return 1
            none = none_found(hive, args.artifact.lower().strip())
            if not rows and fmt != "txt":
                print(f"[!] {none}", file=sys.stderr)
            parts.append(json.dumps({"tool": "ORegHunt", "artifact": args.artifact, "source": hive.source, "rows": rows}, indent=2, default=str)
                         if fmt == "json" else render_artifacts_txt(args.artifact, rows, none) if rows or fmt == "txt" else "")
        elif v == "timeline":
            found = build_timeline(hive, 0, since, until, args.filter)
            rows = found[:args.limit or CONFIG["timeline_limit"]]
            if len(rows) < len(found):
                print(f"[!] the newest {len(rows):,} of {len(found):,} keys, see --limit", file=sys.stderr)
            if fmt == "json":
                parts.append(json.dumps(rows, indent=2))
            elif fmt == "csv":
                buf = io.StringIO()
                w = csv.DictWriter(buf, fieldnames=["timestamp", "filetime", "key", "subkeys", "values"])
                w.writeheader()
                w.writerows([{k: cell(x) for k, x in row.items()} for row in rows])
                parts.append(buf.getvalue())
            else:
                parts.append(render_timeline_txt(rows))
        elif v == "deleted":
            rows = hive.recover_deleted_keys()
            parts.append(json.dumps(rows, indent=2) if fmt == "json" else render_artifacts_txt("deleted", rows, "(no deleted keys in the free space)"))
        else:
            arts = run_all_artifacts(hive)
            everything = run_audit(hive, arts)
            summary["anomalies"] = list(hive.anomalies)
            floor = args.min_severity or CONFIG["min_severity"]
            findings = [f for f in everything if sev_at_least(f["severity"], floor)]
            reached = _fail_on_hit(everything, args.fail_on or "")
            parts.append({"md": lambda: render_findings_md(hive, findings, summary), "json": lambda: render_findings_json(hive, findings, summary, arts),
                          "csv": lambda: render_findings_csv(findings), "sarif": lambda: render_findings_sarif(hive, findings),
                          "html": lambda: render_findings_html(hive, findings, summary, arts),
                          "txt": lambda: render_findings_txt(hive, findings, summary)}[fmt]())
    rc = _emit("\n\n".join(parts), args.output)
    if reached:
        print(f"[FAIL] findings at or above {args.fail_on}", file=sys.stderr)
        return rc or 2
    return rc
