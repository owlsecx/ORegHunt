from __future__ import annotations

from typing import Dict, List, Tuple

from .colours import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]

_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)

# MITRE ATT&CK techniques referenced by the ruleset
MITRE: Dict[str, Tuple[str, str]] = {
    "T1547.001": ("Registry Run Keys / Startup Folder", "Persistence"),
    "T1547.002": ("Authentication Package", "Persistence"),
    "T1547.004": ("Winlogon Helper DLL", "Persistence"),
    "T1547.005": ("Security Support Provider", "Persistence"),
    "T1547.010": ("Port Monitors", "Persistence"),
    "T1547.012": ("Print Processors", "Persistence"),
    "T1547.014": ("Active Setup", "Persistence"),
    "T1543.003": ("Windows Service", "Persistence"),
    "T1546.002": ("Screensaver", "Persistence"),
    "T1546.007": ("Netsh Helper DLL", "Persistence"),
    "T1546.008": ("Accessibility Features", "Persistence"),
    "T1546.009": ("AppCert DLLs", "Persistence"),
    "T1546.010": ("AppInit DLLs", "Persistence"),
    "T1546.011": ("Application Shimming", "Persistence"),
    "T1546.012": ("Image File Execution Options Injection", "Persistence"),
    "T1546.015": ("Component Object Model Hijacking", "Persistence"),
    "T1037.001": ("Logon Script (Windows)", "Persistence"),
    "T1053.005": ("Scheduled Task", "Persistence"),
    "T1137.002": ("Office Test", "Persistence"),
    "T1556.002": ("Password Filter DLL", "Credential Access"),
    "T1003.002": ("Security Account Manager", "Credential Access"),
    "T1003.004": ("LSA Secrets", "Credential Access"),
    "T1003.005": ("Cached Domain Credentials", "Credential Access"),
    "T1112":     ("Modify Registry", "Defense Evasion"),
    "T1562.001": ("Disable or Modify Tools", "Defense Evasion"),
    "T1562.002": ("Disable Windows Event Logging", "Defense Evasion"),
    "T1082":     ("System Information Discovery", "Discovery"),
    "T1016":     ("System Network Configuration Discovery", "Discovery"),
    "T1087.001": ("Local Account", "Discovery"),
    "T1083":     ("File and Directory Discovery", "Discovery"),
    "T1518":     ("Software Discovery", "Discovery"),
    "T1124":     ("System Time Discovery", "Discovery"),
    "T1021.001": ("Remote Desktop Protocol", "Lateral Movement"),
    "T1091":     ("Replication Through Removable Media", "Initial Access"),
    "T1052.001": ("Exfiltration over USB", "Exfiltration"),
    "T1204.002": ("User Execution: Malicious File", "Execution"),
    "T1059":     ("Command and Scripting Interpreter", "Execution"),
    "T1204":     ("User Execution", "Execution"),
    "T1176":     ("Browser Extensions", "Persistence"),
    "T1546":     ("Event Triggered Execution", "Persistence"),
    "T1547":     ("Boot or Logon Autostart Execution", "Persistence"),
    "T1562":     ("Impair Defenses", "Defense Evasion"),
}

def finding(artifact: str, rule: str, severity: str, title: str,
            detail: str = "", guidance: str = "", key: str = "", value: str = "",
            data: str = "", technique: str = "", timestamp: str = "") -> Dict[str, str]:
    if severity not in _SEV_RANK:
        severity = "info"
    tname, tactic = MITRE.get(technique, ("", ""))
    return {
        "artifact": artifact, "rule": rule, "severity": severity, "title": title,
        "detail": detail, "guidance": guidance, "key": key, "value": value,
        "data": data, "technique": technique, "technique_name": tname,
        "tactic": tactic, "timestamp": timestamp,
    }
