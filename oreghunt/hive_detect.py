from __future__ import annotations

from typing import Any, Dict

from .regf_parser import Hive
from .timeutil import filetime_str

HIVE_TYPES = ("SYSTEM", "SOFTWARE", "SAM", "SECURITY", "NTUSER", "USRCLASS", "UNKNOWN")

def detect_hive_type(hive: Hive) -> str:
    """By the keys under the root; the name in the header or of the file only if they do not tell.
    (That name ends in "System32\\Config\\SOFTWARE", so "SYSTEM" in it means nothing.)"""
    kids = {k.name.lower() for k in hive.root().subkeys()}
    if "select" in kids or any(k.startswith("controlset0") for k in kids):
        return "SYSTEM"
    if "local settings" in kids:
        return "USRCLASS"
    if "policy" in kids:
        return "SECURITY"
    if "sam" in kids:
        return "SAM"
    if "software" in kids:
        return "NTUSER"
    if "microsoft" in kids:
        return "SOFTWARE"
    for name in (hive.embedded_name, hive.source):
        last = name.replace("/", "\\").rsplit("\\", 1)[-1].upper().rsplit(".", 1)[0]
        if last in HIVE_TYPES[:-1]:
            return last
    return "UNKNOWN"

def hive_summary(hive: Hive) -> Dict[str, Any]:
    htype = detect_hive_type(hive)
    return {
        "source": hive.source,
        "type": htype,
        "embedded_name": hive.embedded_name,
        "version": f"{hive.major}.{hive.minor}",
        "last_written": filetime_str(hive.last_written),
        "root_offset": f"0x{hive.root_offset:x}",
        "bins_size": hive.bins_size,
        "file_size": len(hive.data),
        "dirty": hive.dirty,
        "checksum_ok": hive.checksum == hive.checksum_calc,
        "anomalies": list(hive.anomalies),
        "root_name": hive.root().name,
        "root_subkeys": hive.root().n_subkeys,
        "root_values": hive.root().n_values,
    }
