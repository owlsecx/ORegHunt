from __future__ import annotations

from .artifacts import none_found
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .artifacts import ARTIFACT_REGISTRY, list_artifacts, run_all_artifacts, run_artifact
from .colours import C, color
from .config import CONFIG, _CONFIG_FILE, save_config
from .demo import run_demo
from .hive_detect import hive_summary
from .identity import __author__, __version__, __website__
from .regf_parser import Hive, HiveError, load_hive
from .render import findings_summary, render_artifacts_txt, render_findings_csv, render_findings_html, render_findings_json, render_findings_md, render_findings_sarif, render_findings_txt, render_key_dump, render_timeline_txt, render_tree
from .rules import AUDIT_RULES, build_timeline, list_rules, run_audit
from .save_export import offer_clipboard, offer_save
from .severity import SEVERITIES, _SEV_RANK, sev_label
from .timeutil import parse_user_date
from .ui import ask, confirm, err, hint, info, ok, print_header, section, spinner_run, table, warn, wrap_print

_LAST: Dict[str, Any] = {
    "hive": None,       # Hive
    "path": "",
    "summary": None,
    "findings": [],
    "artifacts": {},
}

def _set_hive(hive: Hive, path: str = "") -> None:
    _LAST["hive"] = hive
    _LAST["path"] = path or hive.source
    _LAST["summary"] = hive_summary(hive)
    _LAST["findings"] = []
    _LAST["artifacts"] = {}
    CONFIG["last_hive"] = _LAST["path"]
    save_config(CONFIG)

def _need_hive() -> Optional[Hive]:
    h = _LAST.get("hive")
    if h is None:
        err("No hive loaded. Use option 1 or --hive.")
        return None
    return h

def _print_summary(s: Dict[str, Any]) -> None:
    section("Hive summary")
    rows = [
        ["Source", s.get("source", "")],
        ["Type", s.get("type", "")],
        ["Embedded name", s.get("embedded_name", "")],
        ["Version", s.get("version", "")],
        ["Last written", s.get("last_written", "")],
        ["File size", f"{s.get('file_size', 0):,} bytes"],
        ["Bins size", f"{s.get('bins_size', 0):,}"],
        ["Dirty", str(s.get("dirty"))],
        ["Checksum OK", str(s.get("checksum_ok"))],
        ["Root", f"{s.get('root_name')} ({s.get('root_subkeys')} subkeys)"],
    ]
    table(["Field", "Value"], rows)
    anoms = s.get("anomalies") or []
    if anoms:
        warn(f"{len(anoms)} parser anomal{'y' if len(anoms)==1 else 'ies'}:")
        for a in anoms[:8]:
            wrap_print(a, indent=6, clr=C.ORANGE)
        if len(anoms) > 8:
            info(f"… {len(anoms) - 8} more, see the exported report")

def _print_findings(findings: List[Dict[str, str]], limit: int = 0) -> None:
    if not findings:
        ok("No findings at the current severity floor.")
        return
    counts = findings_summary(findings)
    section("Severity totals")
    table(["Severity", "Count"], [[sev_label(s), str(counts[s])] for s in SEVERITIES if counts[s]])
    section("Findings")
    maxr = limit or int(CONFIG.get("max_rows", 60))
    rows = []
    for f in findings[:maxr]:
        tech = f.get("technique", "")
        rows.append([sev_label(f["severity"]), f["rule"],
                     (f["title"][:40] + "…") if len(f["title"]) > 40 else f["title"],
                     tech])
    table(["Sev", "Rule", "Title", "ATT&CK"], rows)
    if len(findings) > maxr:
        info(f"Showing {maxr} of {len(findings)} findings.")
    if CONFIG.get("show_guidance", True) and findings:
        print()
        top = findings[0]
        hint("Top finding guidance:")
        wrap_print(top.get("guidance") or "(none)", indent=6)

# --- INTERACTIVE MODULES ---

def module_open() -> None:
    print_header("Open Registry Hive")
    default = CONFIG.get("last_hive", "")
    path = ask("Path to hive file (SYSTEM/SOFTWARE/SAM/SECURITY/NTUSER.DAT)", default)
    path = path.strip("'\"")
    if not path:
        err("No path given."); return
    try:
        hive = spinner_run("Parsing hive", load_hive, path)
    except HiveError as e:
        err(str(e)); return
    _set_hive(hive, path)
    ok(f"Loaded {Path(path).name} ({len(hive.data):,} bytes)")
    _print_summary(_LAST["summary"])

def module_info() -> None:
    print_header("Hive Information")
    hive = _need_hive()
    if not hive:
        return
    s = hive_summary(hive)
    _print_summary(s)
    section("Cell scan")
    scan = spinner_run("Scanning cells", hive.scan_cells)
    table(["Metric", "Value"], [
        ["Hbins", str(scan["hbins"])],
        ["Allocated", f"{scan['allocated']:,} bytes"],
        ["Free", f"{scan['free']:,} bytes"],
        ["Deleted nk candidates", str(scan["deleted_nk_candidates"])],
    ])
    if scan["cells"]:
        table(["Cell type", "Count"], [[k, str(v)] for k, v in sorted(scan["cells"].items())])

def module_tree() -> None:
    print_header("Key Tree")
    hive = _need_hive()
    if not hive:
        return
    depth = ask("Max depth", str(CONFIG.get("tree_depth", 3)))
    try:
        d = max(1, min(12, int(depth)))
    except ValueError:
        d = 3
    start_path = ask("Start key (blank = root)", "")
    start = hive.open(start_path) if start_path else hive.root()
    if start is None:
        err(f"Key not found: {start_path}"); return
    show_v = confirm("Show values?", False)
    text = render_tree(hive, start, max_depth=d,
                       max_keys=int(CONFIG.get("tree_max_keys", 400)),
                       show_values=show_v)
    print()
    print(text)
    offer_clipboard(text)
    if confirm("Save tree?", False):
        offer_save(text, f"oreghunt-tree-{datetime.now().strftime('%Y%m%d-%H%M%S')}.txt",
                   ask_first=False)

def module_key() -> None:
    print_header("Dump Key")
    hive = _need_hive()
    if not hive:
        return
    path = ask("Key path (backslash-separated)")
    if not path:
        return
    k = hive.open(path)
    if k is None:
        err(f"Key not found: {path}"); return
    text = render_key_dump(k)
    print()
    print(text)
    offer_clipboard(text)
    if confirm("Save dump?", False):
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", path)[:60]
        offer_save(text, f"oreghunt-key-{safe}.txt", ask_first=False)

def module_artifact() -> None:
    print_header("Extract Artifact")
    hive = _need_hive()
    if not hive:
        return
    print()
    for i, (name, desc) in enumerate(list_artifacts(), 1):
        print(f"  {color(f'[{i}]', C.GREEN)} {color(name, C.WHITE):<16} {color(desc, C.DIM)}")
    print()
    choice = ask("Artifact name or number")
    if not choice:
        return
    names = list(ARTIFACT_REGISTRY.keys())
    if choice.isdigit() and 1 <= int(choice) <= len(names):
        name = names[int(choice) - 1]
    else:
        name = choice.lower()
    try:
        rows = spinner_run(f"Extracting {name}", run_artifact, hive, name)
    except ValueError as e:
        err(str(e)); return
    _LAST["artifacts"][name] = rows
    ok(f"{len(rows)} row(s)")
    print()
    show = CONFIG["max_rows"]
    print(render_artifacts_txt(name, rows[:show], none_found(hive, name), full=False))
    if len(rows) > show:
        info(f"Showing {show} of {len(rows)} rows; saving keeps all rows and columns.")
    if rows and confirm("Save artifact extract?", False):
        offer_save(render_artifacts_txt(name, rows),
                   f"oreghunt-{name}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.csv",
                   ask_first=False)

def module_audit() -> None:
    print_header("Full Forensic Audit")
    hive = _need_hive()
    if not hive:
        return
    floor = ask("Minimum severity", CONFIG.get("min_severity", "info"))
    if floor not in _SEV_RANK:
        warn(f"No such severity: {floor} — everything is shown.")
        floor = "info"

    def work() -> Tuple[Dict[str, List[Dict[str, Any]]], List[Dict[str, str]]]:
        arts = run_all_artifacts(hive)
        findings = run_audit(hive, arts, min_severity=floor)
        return arts, findings

    arts, findings = spinner_run("Running audit", work)
    _LAST["artifacts"] = arts
    _LAST["findings"] = findings
    _print_summary(_LAST["summary"] or hive_summary(hive))
    _print_findings(findings)
    if confirm("Export report?", True):
        module_export(auto=True)

def module_timeline() -> None:
    print_header("Key Last-Write Timeline")
    hive = _need_hive()
    if not hive:
        return
    lim = ask("Max rows", str(CONFIG.get("timeline_limit", 60)))
    try:
        n = max(1, min(5000, int(lim)))
    except ValueError:
        n = 60
    pf = ask("Path filter (substring, blank=all)", "")
    try:
        since = parse_user_date(ask("Since (YYYY-MM-DD, blank=none)", ""))
        until = parse_user_date(ask("Until (YYYY-MM-DD, blank=none)", ""), end=True)
    except ValueError as e:
        err(str(e)); return
    found = spinner_run("Building timeline", build_timeline, hive, 0, since, until, pf)
    rows = found[:n]
    text = render_timeline_txt(rows)
    print()
    print(text)
    if len(found) > n:
        info(f"Showing the newest {n:,} of {len(found):,} keys.")
    if confirm("Save timeline?", False):
        offer_save(text, f"oreghunt-timeline-{datetime.now().strftime('%Y%m%d-%H%M%S')}.txt",
                   ask_first=False)

def module_export(auto: bool = False) -> None:
    print_header("Export Report")
    hive = _need_hive()
    if not hive:
        return
    findings = _LAST.get("findings") or []
    if not findings:
        info("No cached findings — running audit first…")
        arts = run_all_artifacts(hive)
        findings = run_audit(hive, arts, min_severity=CONFIG.get("min_severity", "info"))
        _LAST["artifacts"] = arts
        _LAST["findings"] = findings
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  Markdown")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    print(f"  {color('[4]', C.GREEN)}  CSV")
    print(f"  {color('[5]', C.GREEN)}  SARIF 2.1.0")
    print(f"  {color('[6]', C.GREEN)}  HTML")
    fmt = ask("Format", "1")
    summary = _LAST.get("summary") or hive_summary(hive)
    if fmt == "2":
        data, ext = render_findings_md(hive, findings, summary), ".md"
    elif fmt == "3":
        data, ext = render_findings_json(hive, findings, summary, _LAST.get("artifacts")), ".json"
    elif fmt == "4":
        data, ext = render_findings_csv(findings), ".csv"
    elif fmt == "5":
        data, ext = render_findings_sarif(hive, findings), ".sarif.json"
    elif fmt == "6":
        data, ext = render_findings_html(hive, findings, summary, _LAST.get("artifacts")), ".html"
    else:
        data, ext = render_findings_txt(hive, findings, summary), ".txt"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"oreghunt-audit-{Path(hive.source).stem}-{ts}{ext}"
    offer_save(data, base, ask_first=not auto)
    offer_clipboard(data)

def module_demo() -> None:
    print_header("Self-Test (synthetic hive)")
    rc = run_demo(verbose=True)
    if rc == 0:
        ok("Demo passed — all expected artifacts detected.")
    else:
        err(f"Demo failed (exit {rc}).")

def module_settings() -> None:
    print_header("Settings")
    info(f"Config file: {_CONFIG_FILE}")
    print()
    for k, v in CONFIG.items():
        print(f"  {color(k, C.CYAN):<22} {v}")
    print()
    if not confirm("Edit settings?", False):
        return
    CONFIG["save_dir"] = ask("save_dir", CONFIG["save_dir"])
    for key in ("tree_depth", "tree_max_keys", "timeline_limit", "max_rows"):
        text = ask(key, str(CONFIG[key]))
        if text.isdigit() and int(text) > 0:
            CONFIG[key] = int(text)
        else:
            err(f"{key} must be a whole number from 1; {CONFIG[key]} stays.")
    floor = ask("min_severity", CONFIG["min_severity"])
    if floor in _SEV_RANK:
        CONFIG["min_severity"] = floor
    else:
        err(f"No such severity: {floor}; {CONFIG['min_severity']} stays.")
    CONFIG["show_guidance"] = confirm("show_guidance", CONFIG["show_guidance"])
    CONFIG["clipboard"] = confirm("clipboard", CONFIG["clipboard"])
    if save_config(CONFIG):
        ok("Settings saved.")

def module_about() -> None:
    print_header("About ORegHunt")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Scope")
    wrap_print(
        "Offline read-only regf hive parser & forensic auditor. "
        "Stdlib only. Never extracts password hashes or decrypts LSA secrets.",
        indent=4, clr=C.WHITE)
    print()
    section(f"Artifacts ({len(ARTIFACT_REGISTRY)}) / Rules ({len(AUDIT_RULES)})")
    for nm, desc in list_artifacts():
        print(f"  │ {nm:<14} {color(desc, C.DIM)}")
    print()
    hint("Authorized forensic use only. Parse hives you have a right to examine.")


def module_list_artifacts() -> None:
    print_header("Artifacts")
    table(["Name", "Description"], [[n, d] for n, d in list_artifacts()])

def module_list_rules() -> None:
    print_header("Audit Rules")
    table(["ID", "Description"], [[n, d] for n, d in list_rules()])
