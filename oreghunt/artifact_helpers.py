from __future__ import annotations

import codecs
from typing import List

_ROT13 = codecs.getdecoder("rot_13")

def rot13(s: str) -> str:
    return _ROT13(s)[0]

def looks_path(s: str) -> bool:
    if not s or len(s) < 3:
        return False
    u = s.upper()
    return (u.startswith(("C:\\", "D:\\", "E:\\", "F:\\", "%", "\\\\")) or
            "\\WINDOWS\\" in u or "\\SYSTEM32\\" in u or "\\PROGRAM" in u)

def looks_suspicious_path(s: str) -> bool:
    u = (s or "").upper()
    needles = ("\\TEMP\\", "\\TMP\\", "\\APPDATA\\LOCAL\\TEMP\\", "\\USERS\\PUBLIC\\",
               "\\PROGRAMDATA\\", "\\RECYCLER\\", "\\$RECYCLE", "\\DOWNLOADS\\",
               "POWERSHELL", "CMD.EXE /C", "MSHTA", "REGSVR32", "RUNDLL32",
               "CERTUTIL", "BITSADMIN", "WMI", "WScript", "CSCRIPT",
               ".PS1", ".VBS", ".JS ", ".JSE", ".BAT", ".CMD", ".HTA",
               "FROMBASE64", "-ENC ", "-E ", "IEX(", "INVOKE-")
    return any(n in u for n in needles)

def looks_lolbin(s: str) -> bool:
    u = (s or "").upper()
    bins = ("MSHTA.EXE", "REGSVR32.EXE", "RUNDLL32.EXE", "CERTUTIL.EXE",
            "BITSADMIN.EXE", "WMIC.EXE", "INSTALLUTIL.EXE", "CMSTP.EXE",
            "MSBUILD.EXE", "REGASM.EXE", "REGSVCS.EXE", "ODBCCONF.EXE",
            "IEEXEC.EXE", "FORFILES.EXE", "PSEXEC", "WSCRIPT.EXE", "CSCRIPT.EXE")
    return any(b in u for b in bins)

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
