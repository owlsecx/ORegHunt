from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .artifacts import list_artifacts, run_all_artifacts, run_artifact
from .colours import set_no_color
from .config import CONFIG
from .demo import run_demo
from .hive_detect import hive_summary
from .identity import __version__, __website__
from .regf_parser import HiveError, load_hive
from .render import render_artifacts_txt, render_findings_csv, render_findings_json, render_findings_md, render_findings_sarif, render_findings_txt, render_key_dump, render_timeline_txt, render_tree
from .rules import build_timeline, list_rules, run_audit
from .severity import SEVERITIES, _SEV_RANK, sev_at_least
from .timeutil import parse_user_date

_EPILOG = """examples:
  ORegHunt --hive SYSTEM --audit
  ORegHunt --hive SOFTWARE --artifact autoruns -f json -o run.json
  ORegHunt --hive NTUSER.DAT --timeline --limit 100
  ORegHunt --hive SAM --artifact sam --format csv
  ORegHunt --demo
  ORegHunt --list-artifacts
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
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
    parser.add_argument("--format", "-f", choices=["txt", "md", "json", "csv", "sarif"],
                        default="txt", help="output format (default txt)")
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
        return run_demo(verbose=not args.no_color or sys.stderr.isatty())

    if not args.hive:
        parser.error("--hive FILE is required (or use --demo / --list-artifacts / --list-rules)")

    try:
        hive = load_hive(args.hive)
    except HiveError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1

    summary = hive_summary(hive)
    floor = args.min_severity or CONFIG.get("min_severity", "info")
    rc = 0
    out_text = ""

    # Default action if nothing selected: info + short audit
    do_audit = args.audit
    do_tree = args.tree
    do_key = bool(args.key)
    do_art = bool(args.artifact)
    do_tl = args.timeline
    do_info = args.info
    do_del = args.deleted
    if not any((do_audit, do_tree, do_key, do_art, do_tl, do_info, do_del)):
        do_info = True
        do_audit = True

    arts: Dict[str, List[Dict[str, Any]]] = {}
    findings: List[Dict[str, str]] = []

    if do_info and not (do_audit or do_art) and args.format == "txt" and not args.output:
        # human info to stdout
        print(f"source     : {summary['source']}")
        print(f"type       : {summary['type']}")
        print(f"embedded   : {summary['embedded_name']}")
        print(f"version    : {summary['version']}")
        print(f"last_write : {summary['last_written']}")
        print(f"file_size  : {summary['file_size']:,}")
        print(f"dirty      : {summary['dirty']}")
        print(f"checksum_ok: {summary['checksum_ok']}")
        if summary["anomalies"]:
            print("anomalies  :")
            for a in summary["anomalies"]:
                print(f"  - {a}")

    if do_tree:
        depth = args.depth if args.depth is not None else int(CONFIG.get("tree_depth", 3))
        lim = args.limit if args.limit is not None else int(CONFIG.get("tree_max_keys", 400))
        out_text = render_tree(hive, max_depth=depth, max_keys=lim, show_values=args.values)
        rc = _emit(out_text, args.output) or rc

    if do_key:
        k = hive.open(args.key)
        if k is None:
            print(f"[ERROR] key not found: {args.key}", file=sys.stderr)
            return 1
        out_text = render_key_dump(k)
        rc = _emit(out_text, args.output) or rc

    if do_art:
        try:
            rows = run_artifact(hive, args.artifact)
        except KeyError as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        arts[args.artifact] = rows
        if args.format == "json":
            out_text = json.dumps({"tool": "ORegHunt", "artifact": args.artifact,
                                   "source": hive.source, "rows": rows}, indent=2, default=str)
        elif args.format == "csv":
            out_text = render_artifacts_txt(args.artifact, rows)
        else:
            out_text = render_artifacts_txt(args.artifact, rows)
        rc = _emit(out_text, args.output) or rc

    if do_tl:
        lim = args.limit if args.limit is not None else int(CONFIG.get("timeline_limit", 60))
        rows = build_timeline(hive, lim, parse_user_date(args.since or ""),
                              parse_user_date(args.until or ""), args.filter)
        if args.format == "json":
            out_text = json.dumps(rows, indent=2)
        elif args.format == "csv":
            buf = io.StringIO()
            w = csv.DictWriter(buf, fieldnames=["timestamp", "filetime", "key", "subkeys", "values"])
            w.writeheader(); w.writerows(rows)
            out_text = buf.getvalue()
        else:
            out_text = render_timeline_txt(rows)
        rc = _emit(out_text, args.output) or rc

    if do_del:
        rows = hive.recover_deleted_keys(200)
        if args.format == "json":
            out_text = json.dumps(rows, indent=2)
        else:
            out_text = render_artifacts_txt("deleted", rows)
        rc = _emit(out_text, args.output) or rc

    if do_audit:
        arts = run_all_artifacts(hive)
        findings = run_audit(hive, arts, min_severity=floor)
        if args.format == "md":
            out_text = render_findings_md(hive, findings, summary)
        elif args.format == "json":
            out_text = render_findings_json(hive, findings, summary, arts)
        elif args.format == "csv":
            out_text = render_findings_csv(findings)
        elif args.format == "sarif":
            out_text = render_findings_sarif(hive, findings)
        else:
            out_text = render_findings_txt(hive, findings, summary)
        # prefer writing audit when --audit is set.
        emit_out = args.output if not (do_tree or do_key or do_art or do_tl or do_del) else (
            args.output if args.audit else None)
        # Simpler: always emit audit to -o when --audit, else stdout
        rc = _emit(out_text, args.output if args.audit or not (do_tree or do_key or do_art or do_tl) else None) or rc
        if _fail_on_hit(findings, args.fail_on or ""):
            print(f"[FAIL] findings at or above {args.fail_on}", file=sys.stderr)
            rc = max(rc, 2)

    return rc
