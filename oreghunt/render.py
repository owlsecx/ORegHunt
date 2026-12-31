from __future__ import annotations

import csv
import html
import io
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from .hive_detect import hive_summary
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .identity import __author__, __version__, __website__
from .regf_parser import Hive, RegKey, hexdump
from .regtypes import REG_BINARY
from .severity import SEVERITIES
from .ui import stamp

def render_tree(hive: Hive, start: Optional[RegKey] = None, max_depth: int = 3,
                max_keys: int = 400, show_values: bool = False) -> str:
    lines: List[str] = []
    count = 0
    root = start or hive.root()

    def walk(k: RegKey, prefix: str, depth: int, is_last: bool) -> None:
        nonlocal count
        count += 1
        branch = "└── " if is_last else "├── "
        ts = k.timestamp
        meta = f" [{k.n_subkeys} keys, {k.n_values} vals"
        if ts:
            meta += "; " + ts
        meta += "]"
        lines.append(prefix + branch + k.name + meta)
        child_prefix = prefix + ("    " if is_last else "│   ")
        if show_values:
            vals = k.values()
            for i, v in enumerate(vals):
                lastv = (i == len(vals) - 1) and (depth >= max_depth or not k.n_subkeys)
                vb = "└── " if lastv else "├── "
                lines.append(child_prefix + vb + f"{v.display_name} ({v.type_name}) = {v.text(80)}")
        if depth >= max_depth:
            if k.n_subkeys:
                lines.append(child_prefix + "└── …")
            return
        kids = k.subkeys()
        for i, c in enumerate(kids):
            if count >= max_keys:
                lines.append(child_prefix + "└── … (truncated)")
                return
            walk(c, child_prefix, depth + 1, i == len(kids) - 1)

    lines.append(root.name or "(root)")
    kids = root.subkeys()
    for i, c in enumerate(kids):
        if count >= max_keys:
            lines.append("└── … (truncated)")
            break
        walk(c, "", 1, i == len(kids) - 1)
    return "\n".join(lines)

def render_key_dump(key: RegKey) -> str:
    lines = [
        f"Key       : {key.path or key.name}",
        f"Offset    : 0x{key.offset:x}",
        f"Flags     : 0x{key.flags:04x}",
        f"LastWrite : {key.timestamp or '(none)'}",
        f"Subkeys   : {key.n_subkeys}",
        f"Values    : {key.n_values}",
        f"Class     : {key.class_name() or '(none)'}",
        "",
        "Values:",
    ]
    for v in key.values():
        lines.append(f"  {v.display_name}")
        lines.append(f"    Type : {v.type_name}  Size : {v.size}  Inline : {v.inline}")
        lines.append(f"    Data : {v.text(300)}")
        if v.vtype == REG_BINARY and v.size:
            lines.append(hexdump(v.raw(), 128, "           "))
    if key.n_subkeys:
        lines.append("")
        lines.append("Subkeys:")
        for sk in key.subkeys():
            lines.append(f"  {sk.name}  ({sk.timestamp or '—'})  [{sk.n_values} values]")
    return "\n".join(lines)

def findings_summary(findings: List[Dict[str, str]]) -> Dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        c[f.get("severity", "info")] = c.get(f.get("severity", "info"), 0) + 1
    return c

def render_findings_txt(hive: Hive, findings: List[Dict[str, str]],
                        summary: Optional[Dict[str, Any]] = None) -> str:
    lines = [
        "ORegHunt Forensic Audit Report",
        "=" * 60,
        f"Tool      : ORegHunt {__version__}",
        f"Author    : {__author__} ({__website__})",
        f"Generated : {stamp(utc=True)} UTC",
        f"Source    : {hive.source}",
    ]
    if summary:
        for k in ("type", "embedded_name", "version", "last_written", "file_size", "dirty"):
            if k in summary:
                lines.append(f"{k.title():10}: {summary[k]}")
    counts = findings_summary(findings)
    lines.append("")
    lines.append("Severity totals: " + ", ".join(f"{s}={counts[s]}" for s in SEVERITIES))
    lines.append("")
    for i, f in enumerate(findings, 1):
        lines.append("-" * 60)
        lines.append(f"[{i}] {f['severity'].upper()}  {f['rule']}  {f['title']}")
        if f.get("technique"):
            lines.append(f"     MITRE : {f['technique']} {f.get('technique_name','')} "
                         f"({f.get('tactic','')})")
        if f.get("key"):
            lines.append(f"     Key   : {f['key']}")
        if f.get("value"):
            lines.append(f"     Value : {f['value']}")
        if f.get("data"):
            lines.append(f"     Data  : {f['data']}")
        if f.get("timestamp"):
            lines.append(f"     Time  : {f['timestamp']}")
        if f.get("detail"):
            lines.append(f"     Detail: {f['detail']}")
        if f.get("guidance"):
            lines.append(f"     Guide : {f['guidance']}")
    if hive.anomalies:
        lines.append("")
        lines.append("Parser anomalies:")
        for a in hive.anomalies:
            lines.append(f"  - {a}")
    lines.append("")
    lines.append("End of report.")
    return "\n".join(lines)

def _md(text: Any) -> str:
    """Text of a hive must not become a link, a picture or a heading."""
    return re.sub(r"([\\`|<>\[\]!*_#])", r"\\\1", str(text)).replace("\n", " ")

def _code(text: Any) -> str:
    return str(text).replace("`", "'").replace("\n", " ")

def render_findings_md(hive: Hive, findings: List[Dict[str, str]],
                       summary: Optional[Dict[str, Any]] = None) -> str:
    lines = [
        f"# ORegHunt Audit — `{_code(Path(hive.source).name)}`",
        "",
        f"- **Tool**: ORegHunt {__version__}",
        f"- **Generated**: {stamp(utc=True)} UTC",
        f"- **Source**: `{_code(hive.source)}`",
    ]
    if summary:
        lines.append(f"- **Hive type**: {summary.get('type')}")
        lines.append(f"- **Last written**: {summary.get('last_written')}")
    counts = findings_summary(findings)
    lines += ["", "## Severity summary", "",
              "| Severity | Count |", "|---|---|"]
    for s in SEVERITIES:
        lines.append(f"| {s} | {counts[s]} |")
    if hive.anomalies:
        lines += ["", "## Not read or odd", ""] + [f"- {_md(x)}" for x in hive.anomalies]
    lines += ["", "## Findings", ""]
    for i, f in enumerate(findings, 1):
        lines.append(f"### {i}. [{f['severity'].upper()}] {_md(f['title'])}")
        lines.append("")
        lines.append(f"- **Rule**: `{f['rule']}`")
        if f.get("technique"):
            lines.append(f"- **ATT&CK**: {f['technique']} — {f.get('technique_name')} "
                         f"({f.get('tactic')})")
        if f.get("key"):
            lines.append(f"- **Key**: `{_code(f['key'])}`")
        if f.get("value"):
            lines.append(f"- **Value**: `{_code(f['value'])}`")
        if f.get("data"):
            lines.append(f"- **Data**: `{_code(f['data'])}`")
        if f.get("timestamp"):
            lines.append(f"- **Timestamp**: {f['timestamp']}")
        if f.get("detail"):
            lines.append(f"- **Detail**: {_md(f['detail'])}")
        if f.get("guidance"):
            lines.append(f"- **Guidance**: {f['guidance']}")
        lines.append("")
    return "\n".join(lines)

def render_findings_json(hive: Hive, findings: List[Dict[str, str]],
                         summary: Optional[Dict[str, Any]] = None,
                         artifacts: Optional[Dict[str, List[Dict[str, Any]]]] = None) -> str:
    doc = {
        "tool": "ORegHunt", "version": __version__, "author": __author__,
        "generated": stamp(utc=True), "source": hive.source,
        "summary": summary or hive_summary(hive),
        "severity_counts": findings_summary(findings),
        "findings": findings,
        "anomalies": hive.anomalies,
    }
    if artifacts is not None:
        doc["artifacts"] = artifacts
    return json.dumps(doc, indent=2, default=str)

def render_findings_csv(findings: List[Dict[str, str]]) -> str:
    buf = io.StringIO()
    cols = ["severity", "rule", "title", "technique", "technique_name", "tactic",
            "artifact", "key", "value", "data", "timestamp", "detail", "guidance"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for f in findings:
        w.writerow({k: cell(v) for k, v in f.items()})
    return buf.getvalue()

def render_findings_sarif(hive: Hive, findings: List[Dict[str, str]]) -> str:
    """SARIF 2.1.0."""
    rules = {}
    for f in findings:
        rid = f["rule"]
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f.get("detail") or f["title"]},
                "help": {"text": f.get("guidance") or ""},
                "properties": {"technique": f.get("technique", ""),
                               "tactic": f.get("tactic", "")},
            }
    level_map = {"critical": "error", "high": "error", "medium": "warning",
                 "low": "note", "info": "note"}
    results = []
    for f in findings:
        results.append({
            "ruleId": f["rule"],
            "level": level_map.get(f["severity"], "note"),
            "message": {"text": f["title"] + ((" — " + f["detail"]) if f.get("detail") else "")},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": quote(Path(hive.source).name)}},
                **({"logicalLocations": [{"fullyQualifiedName": f["key"]}]} if f.get("key") else {}),
            }],
            "properties": {
                "severity": f["severity"], "artifact": f.get("artifact"),
                "key": f.get("key"), "value": f.get("value"), "data": f.get("data"),
                "technique": f.get("technique"), "timestamp": f.get("timestamp"),
            },
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ORegHunt",
                    "version": __version__,
                    "informationUri": "https://" + __website__,
                    "rules": list(rules.values()),
                }
            },
            "results": results,
            "columnKind": "utf16CodeUnits",
        }],
    }
    return json.dumps(sarif, indent=2)

def render_findings_html(hive: Hive, findings: List[Dict[str, str]], summary: Optional[Dict[str, Any]] = None,
                         artifacts: Optional[Dict[str, List[Dict[str, Any]]]] = None) -> str:
    """Self-contained page; everything from the hive is escaped."""
    summary, counts = summary or hive_summary(hive), findings_summary(findings)
    body = html_tiles([(s.capitalize(), counts[s], "") for s in SEVERITIES])
    if hive.anomalies:
        body += "<h2>Not read or odd</h2><ul>" + "".join(f"<li>{html.escape(x)}</li>" for x in hive.anomalies) + "</ul>"
    body += html_search("Filter by key, value or text…")
    rows = [[(html_chip(f["severity"].upper(), f["severity"]), ""), f["rule"], f["title"], f["key"], f["value"], f["data"], f["detail"], f["timestamp"],
             f"{f['technique']} {f['technique_name']}", f["guidance"]] for f in findings]
    body += "<h2>Findings</h2>" + (html_table(["Severity", "Rule", "Finding", "Key", "Value", "Data", "Detail", "Time", "ATT&CK", "What to do"], rows, True) if rows else "<p>none</p>")
    for name, found in (artifacts or {}).items():
        if not found:
            continue
        cols = list(dict.fromkeys(k for x in found for k in x if k not in ("artifact", "raw", "preview")))
        body += f"<h2>{html.escape(name)} ({len(found):,})</h2>" + html_table(cols, [[x.get(c, "") for c in cols] for x in found[:2000]], True)
        if len(found) > 2000:
            body += f"<p>{len(found) - 2000:,} more, see --artifact {html.escape(name)} --format csv</p>"
    meta = [("Generated", stamp(utc=True) + " UTC"), ("Hive", hive.source), ("Type", summary["type"]), ("Last written", summary["last_written"]), ("Dirty", summary["dirty"])]
    return html_page("ORegHunt", __version__, f"{__author__} · {__website__}", "Registry hive audit", meta, body)

def render_info(summary: Dict[str, Any]) -> str:
    lines = [f"{label:<11}: {summary[key]}" for label, key in (("source", "source"), ("type", "type"), ("embedded", "embedded_name"), ("version", "version"),
             ("last_write", "last_written"), ("file_size", "file_size"), ("dirty", "dirty"), ("checksum_ok", "checksum_ok"))]
    if summary["anomalies"]:
        lines += ["anomalies  :"] + [f"  - {x}" for x in summary["anomalies"]]
    return "\n".join(lines)

def render_timeline_txt(rows: List[Dict[str, str]]) -> str:
    lines = ["Timestamp (UTC)          Subkeys  Values  Key", "-" * 78]
    for r in rows:
        lines.append(f"{r['timestamp']:<24} {r['subkeys']:>7}  {r['values']:>6}  {r['key']}")
    return "\n".join(lines)

def cell(value: Any) -> Any:
    """A spreadsheet must not run what a value begins with."""
    return "'" + value if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t") else value

def render_artifacts_txt(name: str, rows: List[Dict[str, Any]], empty: str = "", full: bool = True) -> str:
    """CSV of the rows; full=False keeps the eight most telling columns."""
    if not rows:
        return (empty or f"(no {name} artifacts found)") + "\n"
    # collect columns
    keys: List[str] = []
    for r in rows:
        for k in r:
            if k not in keys and k != "raw":
                keys.append(k)
    prefer = ["severity", "name", "path", "value", "data", "image", "timestamp", "key"]
    cols = [c for c in prefer if c in keys] + [c for c in keys if c not in prefer]
    cols = cols if full else cols[:8]
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow({c: cell(r.get(c, "")) for c in cols})
    return buf.getvalue()
