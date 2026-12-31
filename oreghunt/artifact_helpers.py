from __future__ import annotations

import codecs
import re
from typing import List, Tuple

_ROT13 = codecs.getdecoder("rot_13")

def rot13(s: str) -> str:
    return _ROT13(s)[0]

def looks_path(s: str) -> bool:
    if not s or len(s) < 3:
        return False
    u = s.upper()
    return (u.startswith(("C:\\", "D:\\", "E:\\", "F:\\", "%", "\\\\")) or
            "\\WINDOWS\\" in u or "\\SYSTEM32\\" in u or "\\PROGRAM" in u)

_ANYONE = re.compile(r"\\(?:temp|tmp|users\\public|\$recycle\.bin|recycler|downloads|perflogs)\\|%(?:temp|tmp|public)%", re.I)
_CODE = r"(?:exe|dll|scr|com|pif|cpl|ps1|vbs|vbe|js|jse|wsf|hta|bat|cmd|sys)"
_LOOSE = re.compile(rf"\\(?:appdata\\(?:roaming|local)|programdata|users\\[^\\]+)\\[^\\/:*?\"<>|]+\.{_CODE}\b", re.I)
_STREAM = re.compile(rf"\.\w{{1,5}}:[^\\/\s:\"]+\.{_CODE}\b", re.I)
_SCRIPT = re.compile(r"\.(?:ps1|vbs|vbe|js|jse|wsf|hta|bat|cmd)(?![\w.])", re.I)
_SYSTEM = re.compile(r"[a-z]:\\(?:windows|winnt|program files(?: \(x86\))?)\\", re.I)
_LOADS = (
    (r"\b(?:powershell|pwsh)\b.*(?:\s[-/]e(?:nc?|nco\w*)?\s|\biex\b|invoke-(?:expression|webrequest)|download(?:string|file)|frombase64|net\.webclient|\s[-/]w\w*\s+hid)",
     "PowerShell with encoded, hidden or downloaded code"),
    (r"\bmshta\b.*(?:https?:|javascript:|vbscript:)", "mshta runs code from an address"),
    (r"\bregsvr32\b.*(?:/i:\s*https?:|scrobj)", "regsvr32 loads a script"),
    (r"\brundll32\b.*(?:javascript:|https?:)", "rundll32 runs a script"),
    (r"\bcertutil\b.*(?:urlcache|[-/]decode)", "certutil fetches or decodes a file"),
    (r"\bbitsadmin\b.*/(?:transfer|addfile)", "bitsadmin fetches a file"),
    (r"\bwmic\b.*(?:process\s+call\s+create|/format:\s*https?:)", "wmic starts a program"),
)
_HELPERS = re.compile(r"\b(powershell|pwsh|mshta|wscript|cscript|regsvcs|regasm|installutil|msbuild|cmstp|odbcconf|forfiles|psexec\w*|bitsadmin|certutil|wmic)(?:\.exe)?\b", re.I)

def judge(command: str) -> Tuple[str, str]:
    """(severity, reason) of a command line or path, ("", "") if nothing about it is odd.
    Windows itself starts much through rundll32 and from ProgramData: the names alone say nothing."""
    s = (command or "").replace('"', "")
    for pattern, why in _LOADS:
        if re.search(pattern, s, re.I):
            return "high", why
    if _STREAM.search(s):
        return "high", "runs a hidden data stream of a file"
    if _ANYONE.search(s):
        return "high", "lies in a folder for temporary or public files"
    if _LOOSE.search(s):
        return "medium", "lies directly in a data or profile folder"
    m = _HELPERS.search(s)
    if m:
        return "medium", f"started through {m.group(1).lower()}"
    if re.search(r"\b(?:rundll32|regsvr32)\b", s, re.I) and any(not _SYSTEM.match(p) for p in re.findall(r"[a-z]:\\[^,]+", s, re.I)):
        return "medium", "loads a library from outside Windows and Program Files"
    if _SCRIPT.search(s):
        return "medium", "is a script"
    return "", ""

def ascii_from_bytes(b: bytes, min_len: int = 4) -> List[str]:
    out: List[str] = []
    cur: List[int] = []
    for x in b + b"\x00":
        if 32 <= x < 127:
            cur.append(x)
        else:
            if len(cur) >= min_len:
                out.append(bytes(cur).decode("ascii"))
            cur = []
    return out

def utf16_from_bytes(b: bytes, min_len: int = 4) -> List[str]:
    out: List[str] = []
    i = 0
    while i + 2 <= len(b):
        if b[i + 1] == 0 and 32 <= b[i] < 127:
            j = i
            chars = []
            while j + 2 <= len(b) and b[j + 1] == 0 and 32 <= b[j] < 127:
                chars.append(chr(b[j])); j += 2
            if len(chars) >= min_len:
                out.append("".join(chars))
            i = j
        else:
            i += 2
    return out

def binary_preview(b: bytes, limit: int = 64) -> str:
    if not b:
        return "(empty)"
    ascii_s = "".join(chr(x) if 32 <= x < 127 else "." for x in b[:limit])
    return f"{b[:limit].hex(' ')}  |  {ascii_s}" + (f"  (+{len(b)-limit} B)" if len(b) > limit else "")
