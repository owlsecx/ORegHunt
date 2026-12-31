from __future__ import annotations

from .hive_detect import detect_hive_type
import re
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Tuple

from .artifact_helpers import looks_path
from .artifacts import run_all_artifacts
from .regf_parser import Hive
from .severity import _SEV_RANK, finding, sev_at_least
from .timeutil import filetime_str, filetime_to_dt

RuleFn = Callable[[Hive, Dict[str, List[Dict[str, Any]]]], List[Dict[str, str]]]

def _rule(fid: str, title: str, severity: str, artifact: str, detail: str,
          guidance: str, technique: str = "", key: str = "", value: str = "",
          data: str = "", timestamp: str = "") -> Dict[str, str]:
    return finding(artifact=artifact, rule=fid, severity=severity, title=title,
                   detail=detail, guidance=guidance, key=key, value=value,
                   data=data, technique=technique, timestamp=timestamp)

def rule_run_keys(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    for r in arts.get("autoruns", []):
        data = str(r.get("data", ""))
        loc = r.get("location", r.get("key", ""))
        sev = r.get("severity", "info")
        title = "Autorun entry: " + str(r.get("value", ""))
        guide = ("Verify the binary hash/reputation, check code-signing, and correlate "
                 "with Prefetch/Amcache/ShimCache. Confirm the publisher expected this Run key.")
        out.append(_rule("RUN-001", title, sev, "autoruns",
                         f"{loc} → {r.get('value')} = {data}" + (f" ({r['flag']})" if r.get("flag") else ""), guide,
                         "T1547.001", r.get("key", ""), str(r.get("value", "")),
                         data, r.get("timestamp", "")))
    return out

def rule_suspicious_services(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    for r in arts.get("services", []):
        sev = r.get("severity", "info")
        if sev in ("info", "low"):
            continue
        start = r.get("start")
        start_s = {0: "Boot", 1: "System", 2: "Auto", 3: "Manual", 4: "Disabled"}.get(start, str(start))
        out.append(_rule("SVC-001", f"Service of interest: {r.get('name')}",
                         sev, "services",
                         f"Start={start_s} ImagePath={r.get('image')} ServiceDll={r.get('dll') or '-'} ({r.get('flag','')})",
                         "Inspect the ImagePath binary, service DLL (Parameters\\ServiceDll), "
                         "and recent modifications. Compare against a known-good baseline.",
                         "T1543.003", r.get("key", ""), "ImagePath",
                         str(r.get("image", "")), r.get("timestamp", "")))
    return out

def rule_winlogon(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    for r in arts.get("winlogon", []):
        sev = r.get("severity", "info")
        if sev in ("info", "low"):
            # still report Shell/Userinit as informational baseline
            if r.get("value") not in ("Shell", "Userinit"):
                continue
            sev = "info"
        out.append(_rule("WLG-001", f"Winlogon {r.get('value')}",
                         sev, "winlogon",
                         f"{r.get('value')} = {r.get('data')}" + (f" ({r['flag']})" if r.get("flag") else ""),
                         "Expected Shell is explorer.exe and Userinit ends with userinit.exe. "
                         "Any appended binary is classic persistence (T1547.004).",
                         "T1547.004", r.get("key", ""), str(r.get("value", "")),
                         str(r.get("data", "")), r.get("timestamp", "")))
    return out

def rule_ifeo(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    for r in arts.get("ifeo", []):
        if not r.get("debugger"):
            continue
        out.append(_rule("IFE-001", f"IFEO Debugger on {r.get('name')}",
                         r.get("severity", "high"), "ifeo",
                         f"Debugger={r.get('debugger')} GlobalFlag={r.get('globalflag')}",
                         "IFEO Debugger hijacks process launch. Remove unauthorized Debugger "
                         "values and inspect the debugger binary. Also used for sethc/utilman "
                         "sticky-keys backdoors (T1546.008 / T1546.012).",
                         "T1546.012", r.get("key", ""), "Debugger",
                         str(r.get("debugger", "")), r.get("timestamp", "")))
    return out

def rule_appinit(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    for r in arts.get("appinit", []):
        if not r.get("data"):
            continue
        out.append(_rule("AIN-001", "AppInit_DLLs configured",
                         r.get("severity", "high"), "appinit",
                         f"AppInit_DLLs={r.get('data')} LoadAppInit_DLLs={r.get('load')}",
                         "AppInit DLLs load into every user-mode process that links user32. "
                         "Require RequireSignedAppInit_DLLs=1 and remove unknown DLLs.",
                         "T1546.010", r.get("key", ""), "AppInit_DLLs",
                         str(r.get("data", "")), r.get("timestamp", "")))
    return out

def rule_lsa(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    for r in arts.get("lsa_packages", []):
        out.append(_rule("LSA-001", f"LSA package: {r.get('value')}",
                         r.get("severity", "info"), "lsa_packages",
                         str(r.get("data", "")) + (f" ({r['flag']})" if r.get("flag") else ""),
                         "Compare Authentication/Security/Notification Packages against a "
                         "baseline. Unauthorized packages = T1547.002 / T1547.005.",
                         "T1547.002", r.get("key", ""), str(r.get("value", "")),
                         str(r.get("data", "")), r.get("timestamp", "")))
    for r in arts.get("lsa_secrets", []):
        if r.get("artifact") == "lsa_secrets" and r.get("present"):
            out.append(_rule("LSA-002", f"LSA Secrets key present ({r.get('count')} entries)",
                             "info", "lsa_secrets",
                             f"Names: {r.get('names', '')}",
                             "ORegHunt only flags presence. Use a dedicated, authorized "
                             "credential-recovery workflow if decryption is required — "
                             "never in routine triage.",
                             "T1003.004", r.get("key", ""), "", "",
                             r.get("timestamp", "")))
        elif r.get("artifact") == "lsa_secret_name" and r.get("severity") in ("high", "medium"):
            out.append(_rule("LSA-003", f"Sensitive LSA secret name: {r.get('name')}",
                             r.get("severity", "high"), "lsa_secrets",
                             "Secret value NOT read or decrypted.",
                             "Correlate with lateral-movement / DCSync / machine-account "
                             "abuse. Presence of _SC_* indicates stored service passwords.",
                             "T1003.004", r.get("key", ""), str(r.get("name", "")), "",
                             ""))
    return out

def rule_usb(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    usb = [r for r in arts.get("usb", []) if r.get("artifact") == "usbstor"]
    if usb:
        out.append(_rule("USB-001", f"USBSTOR history: {len(usb)} device instance(s)",
                         "info", "usb",
                         "; ".join(f"{r.get('friendly') or r.get('device')} [{r.get('timestamp','')}]"
                                   for r in usb[:8]),
                         "Map serials to MountedDevices and setupapi logs. Useful for "
                         "removable-media exfil / malware dropper timelines (T1091 / T1052.001).",
                         "T1091", usb[0].get("key", ""), "", "", usb[0].get("timestamp", "")))
    for r in usb:
        if r.get("timestamp"):
            out.append(_rule("USB-002", f"USB device: {r.get('friendly') or r.get('device')}",
                             "info", "usb",
                             f"Instance={r.get('instance')} Mfg={r.get('mfg')}",
                             "Record serial, first/last connect from SYSTEM and setupapi.dev.log.",
                             "T1091", r.get("key", ""), "", str(r.get("device", "")),
                             r.get("timestamp", "")))
    return out

def rule_userassist(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    for r in arts.get("userassist", []):
        sev = r.get("severity", "info")
        if sev == "info" and not (looks_path(str(r.get("name", ""))) or str(r.get("name","")).endswith(".exe")):
            continue
        out.append(_rule("UA-001", f"UserAssist: {r.get('name')}",
                         sev, "userassist",
                         f"run_count={r.get('run_count')} last_run={r.get('last_run')}",
                         "UserAssist proves GUI execution. Cross-check Prefetch, Amcache, "
                         "ShimCache and $MFT timestamps.",
                         "T1204.002", r.get("key", ""), str(r.get("name", "")),
                         "", r.get("last_run", "") or r.get("timestamp", "")))
    return out

def rule_shimcache(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    items = arts.get("shimcache", [])
    if not items:
        return out
    sus = [r for r in items if r.get("severity") in ("medium", "high", "critical")]
    out.append(_rule("SHIM-001", f"ShimCache entries: {len(items)} (suspicious: {len(sus)})",
                     "info" if not sus else "medium", "shimcache",
                     f"Formats: {sorted({r.get('format','') for r in items})}",
                     "ShimCache records path + last-modified (not always execution). "
                     "Prioritize entries under Temp/Users/Public and LOLBins.",
                     "T1204.002", items[0].get("key", ""), "", "", ""))
    for r in sus:
        out.append(_rule("SHIM-002", f"Suspicious ShimCache path: {r.get('path')}",
                         r.get("severity", "medium"), "shimcache",
                         f"last_modified={r.get('last_modified')} format={r.get('format')}",
                         "Confirm execution via Prefetch/UserAssist/BAM/DAM. Collect the file.",
                         "T1059", r.get("key", ""), "", str(r.get("path", "")),
                         r.get("last_modified", "")))
    return out

def rule_sam(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    users = arts.get("sam", [])
    if not users:
        return out
    out.append(_rule("SAM-001", f"SAM accounts enumerated: {len(users)}",
                     "info", "sam",
                     ", ".join(f"{u.get('name') or '?'}(RID {u.get('rid')})" for u in users[:12]),
                     "Metadata only. Look for recently created local admins, PasswordNotRequired, "
                     "and locked accounts. Hash dumping is out of scope for ORegHunt.",
                     "T1087.001", users[0].get("key", ""), "", "", ""))
    for u in users:
        flags = str(u.get("flag_names", ""))
        if "PasswordNotRequired" in flags and "Disabled" not in flags:
            out.append(_rule("SAM-002", f"Account password not required: {u.get('name')}",
                             "high", "sam", flags,
                             "Enable password requirement / disable the account.",
                             "T1087.001", u.get("key", ""), "F", "", u.get("last_logon", "")))
        if "AccountAutoLocked" in flags:
            out.append(_rule("SAM-003", f"Account locked: {u.get('name')}",
                             "high", "sam", flags,
                             "Possible brute-force. Check Security event log 4625/4740.",
                             "T1087.001", u.get("key", ""), "F", "", u.get("last_logon", "")))
        if u.get("rid") == 500 and "Disabled" not in flags:
            out.append(_rule("SAM-004", "Built-in Administrator (RID 500) is enabled",
                             "medium", "sam", f"last_logon={u.get('last_logon')}",
                             "Prefer disabling RID 500 and using a named admin with LAPS.",
                             "T1087.001", u.get("key", ""), "", str(u.get("name", "")),
                             u.get("last_logon", "")))
    return out

def rule_rdp(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    for r in arts.get("rdp", []):
        host = r.get("host") or r.get("data") or r.get("value")
        out.append(_rule("RDP-001", f"RDP connection artifact: {host}",
                         "info", "rdp",
                         f"user={r.get('username','')} data={r.get('data','')}",
                         "Indicates RDP client usage from this profile. Correlate with "
                         "Security 4624/4625 and TerminalServices logs on the target.",
                         "T1021.001", r.get("key", ""), str(r.get("value", r.get("host", ""))),
                         str(r.get("data", "")), r.get("timestamp", "")))
    for r in arts.get("security", []):
        if r.get("artifact") == "rdp_config" and r.get("enabled"):
            out.append(_rule("RDP-002", "RDP listening enabled (fDenyTSConnections=0)",
                             "medium", "rdp_config",
                             "Remote Desktop is allowed on this host.",
                             "Confirm firewall scope, NLA (UserAuthentication), and exposure.",
                             "T1021.001", r.get("key", ""), "fDenyTSConnections",
                             str(r.get("data", "")), r.get("timestamp", "")))
    return out

def rule_typed(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    for r in arts.get("typed", []):
        sev = r.get("severity", "info")
        if sev == "info":
            continue
        out.append(_rule("TYP-001", f"Suspicious typed entry: {r.get('data')}",
                         sev, "typed",
                         f"{r.get('key')} / {r.get('value')}",
                         "TypedURLs/TypedPaths/RunMRU show investigator-relevant user activity. "
                         "Capture browser history and DNS for the same window.",
                         "T1204", r.get("key", ""), str(r.get("value", "")),
                         str(r.get("data", "")), r.get("timestamp", "")))
    return out

def rule_persistence_misc(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    for r in arts.get("persistence", []):
        sev = r.get("severity", "info")
        if sev in ("info",):
            continue
        title = r.get("artifact", "persistence") + ": " + str(r.get("name") or r.get("value") or r.get("key"))
        out.append(_rule("PER-001", title, sev, str(r.get("artifact", "persistence")),
                         f"data={r.get('data', r.get('stub', ''))}",
                         "Review this alternate persistence location against a gold image.",
                         str(r.get("technique", "T1547")), r.get("key", ""),
                         str(r.get("value", "")), str(r.get("data", r.get("stub", ""))),
                         r.get("timestamp", "")))
    return out

def rule_security_tamper(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    for r in arts.get("security", []):
        if r.get("severity") in ("high", "critical", "medium"):
            out.append(_rule("SEC-001", f"Security setting: {r.get('value') or r.get('name')}",
                             r.get("severity", "medium"), str(r.get("artifact", "security")),
                             f"{r.get('key')} = {r.get('data', r.get('enable', ''))}",
                             "Tampering with Defender/UAC/Firewall is common post-exploitation "
                             "(T1562.001). Validate against GPO and baseline.",
                             "T1562.001", r.get("key", ""), str(r.get("value", "")),
                             str(r.get("data", "")), r.get("timestamp", "")))
    return out

def rule_network_info(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    for r in arts.get("network", []):
        art = r.get("artifact", "network")
        if art == "computer_name":
            out.append(_rule("NET-001", f"ComputerName = {r.get('data')}",
                             "info", "network", str(r.get("data", "")),
                             "Anchor host identity for the case.",
                             "T1082", r.get("key", ""), "ComputerName",
                             str(r.get("data", "")), r.get("timestamp", "")))
        elif art == "timezone":
            out.append(_rule("NET-002", f"TimeZone = {r.get('standard')}",
                             "info", "network",
                             f"Bias={r.get('bias')} Daylight={r.get('daylight')}",
                             "Use for timeline timezone conversion.",
                             "T1124", r.get("key", ""), "StandardName",
                             str(r.get("standard", "")), r.get("timestamp", "")))
        elif art == "network":
            out.append(_rule("NET-003", f"Hostname={r.get('hostname')} Domain={r.get('domain')}",
                             "info", "network",
                             f"DNS={r.get('nameserver')}",
                             "Network identity / domain join evidence.",
                             "T1016", r.get("key", ""), "", "",
                             r.get("timestamp", "")))
        elif art == "network_iface" and r.get("ip"):
            out.append(_rule("NET-004", f"Interface {r.get('guid','')[:12]}… IP={r.get('ip')}",
                             "info", "network",
                             f"gw={r.get('gateway')} dhcp={r.get('dhcp')}",
                             "Correlate with DHCP leases and NetFlow.",
                             "T1016", r.get("key", ""), "", str(r.get("ip", "")),
                             r.get("timestamp", "")))
    return out

def rule_software(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    sw = arts.get("software", [])
    if not sw:
        return out
    out.append(_rule("SW-001", f"Installed software entries: {len(sw)}",
                     "info", "software",
                     ", ".join(str(s.get("name", "")) for s in sw[:10]),
                     "Inventory for vulnerable / unauthorized software discovery (T1518).",
                     "T1518", "", "", "", ""))
    known = re.compile(r"\b(psexec|mimikatz|procdump|lazagne|rubeus|cobalt ?strike|meterpreter|nc\.exe|netcat|ncat|tor browser|teamviewer|anydesk|rustdesk)\b")
    for s in sw:
        name = str(s.get("name", "")).lower()
        if known.search(name):
            out.append(_rule("SW-002", f"Potentially dual-use software: {s.get('name')}",
                             "medium", "software",
                             f"ver={s.get('version')} pub={s.get('publisher')} loc={s.get('location')}",
                             "Confirm business justification; collect binary if unauthorized.",
                             "T1518", s.get("key", ""), "", str(s.get("name", "")),
                             s.get("timestamp", "")))
    return out

def rule_anomalies(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    out = []
    if hive.dirty:
        out.append(_rule("PAR-001", "Hive is dirty (seq1 != seq2)",
                         "medium", "parser",
                         "Transaction logs (*.LOG / *.LOG1 / *.LOG2) were not applied.",
                         "For a live image, prefer a dirty-hive recovery tool before conclusions. "
                         "ORegHunt continues in tolerant mode.",
                         "T1083", hive.source, "", "", filetime_str(hive.last_written)))
    if hive.checksum != hive.checksum_calc:
        out.append(_rule("PAR-002", "Base-block checksum mismatch",
                         "low", "parser",
                         f"stored=0x{hive.checksum:08x} calc=0x{hive.checksum_calc:08x}",
                         "May indicate truncation, carving, or tampering of the regf header.",
                         "T1083", hive.source, "", "", ""))
    if detect_hive_type(hive) == "UNKNOWN":
        out.append(_rule("PAR-004", "Type of the hive not recognised, almost nothing could be judged",
                         "medium", "parser", "Its keys are those of no hive this tool knows: SYSTEM, SOFTWARE, SAM, SECURITY, NTUSER.DAT, UsrClass.dat.",
                         "Use the key tree and the timeline.", "", hive.source))
    others = [x for x in hive.anomalies if "checksum mismatch" not in x and "hive is dirty" not in x]
    if others:
        out.append(_rule("PAR-003", f"Parser anomalies recorded: {len(others)}",
                         "low", "parser",
                         "; ".join(others[:5]),
                         "Review anomalies list in the report. Findings from corrupt regions "
                         "may be incomplete.",
                         "T1083", hive.source, "", "", ""))
    return out

_HOT = re.compile(r"(?:\\currentversion\\(?:run|runonce|runonceex|winlogon)|\\image file execution options\\[^\\]+|\\command processor|^controlset\d+\\services\\[^\\]+)$", re.I)

def rule_timeline_hot(hive: Hive, arts: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    """Keys for persistence that were written shortly before the hive was."""
    hive_ts = filetime_to_dt(hive.last_written)
    if hive_ts is None:
        return []
    hot = []
    for k, _d in hive.walk():
        kt = filetime_to_dt(k.last_written)
        if kt and _HOT.search(k.path) and hive_ts - timedelta(days=7) <= kt <= hive_ts + timedelta(days=1):
            hot.append(k)
    hot.sort(key=lambda k: -k.last_written)
    # Windows and its updates write there too, so it is a place to look first, no fault
    out = [_rule("TL-001", f"Recently written persistence key: {k.path}", "low", "timeline",
                 f"last_write={k.timestamp} hive_stamp={filetime_str(hive.last_written)}",
                 "Key was modified within 7 days of the hive stamp — prioritize.",
                 "T1112", k.path, "", "", k.timestamp) for k in hot[:25]]
    if len(hot) > 25:
        out.append(_rule("TL-002", f"{len(hot) - 25} more persistence keys were written in that week", "low", "timeline",
                         "Only the newest 25 are listed.", "Use the timeline with a path filter.", "T1112"))
    return out

AUDIT_RULES: Dict[str, Tuple[str, RuleFn]] = {
    "RUN":  ("Autorun / Run keys", rule_run_keys),
    "SVC":  ("Windows services", rule_suspicious_services),
    "WLG":  ("Winlogon helpers", rule_winlogon),
    "IFE":  ("IFEO debuggers", rule_ifeo),
    "AIN":  ("AppInit DLLs", rule_appinit),
    "LSA":  ("LSA packages & secrets presence", rule_lsa),
    "USB":  ("USB device history", rule_usb),
    "UA":   ("UserAssist execution", rule_userassist),
    "SHIM": ("ShimCache / AppCompatCache", rule_shimcache),
    "SAM":  ("SAM account metadata", rule_sam),
    "RDP":  ("RDP artifacts", rule_rdp),
    "TYP":  ("Typed URLs / paths", rule_typed),
    "PER":  ("Misc persistence", rule_persistence_misc),
    "SEC":  ("Security product tampering", rule_security_tamper),
    "NET":  ("Network / host identity", rule_network_info),
    "SW":   ("Software inventory", rule_software),
    "PAR":  ("Parser / hive integrity", rule_anomalies),
    "TL":   ("Recent persistence key writes", rule_timeline_hot),
}

def list_rules() -> List[Tuple[str, str]]:
    return [(k, v[0]) for k, v in AUDIT_RULES.items()]

def run_audit(hive: Hive, arts: Optional[Dict[str, List[Dict[str, Any]]]] = None,
              min_severity: str = "info") -> List[Dict[str, str]]:
    if arts is None:
        arts = run_all_artifacts(hive)
    findings: List[Dict[str, str]] = []
    for _rid, (_desc, fn) in AUDIT_RULES.items():
        try:
            findings.extend(fn(hive, arts))
        except Exception as e:
            hive.anomaly(f"rule {_rid} failed: {e}")
    findings = [f for f in findings if sev_at_least(f["severity"], min_severity)]
    findings.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f.get("technique", ""), f.get("title", "")))
    return findings

# --- TIMELINE ---

def build_timeline(hive: Hive, limit: int = 200,
                   since: Optional[datetime] = None,
                   until: Optional[datetime] = None,
                   path_filter: str = "") -> List[Dict[str, str]]:
    """Newest first; limit 0 gives all of them."""
    rows: List[Dict[str, str]] = []
    pf = path_filter.lower()
    for k, _d in hive.walk():
        if not k.last_written:
            continue
        if pf and pf not in k.path.lower():
            continue
        dt = filetime_to_dt(k.last_written)
        if dt is None:
            continue
        if since and dt < since:
            continue
        if until and dt > until:
            continue
        rows.append({"timestamp": filetime_str(k.last_written), "filetime": str(k.last_written),
                     "key": k.path, "subkeys": str(k.n_subkeys), "values": str(k.n_values)})
    rows.sort(key=lambda r: int(r["filetime"]), reverse=True)
    return rows[:limit] if limit else rows
