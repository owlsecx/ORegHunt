from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from .regf_parser import Hive
from .timeutil import filetime_str

HIVE_TYPES = ("SYSTEM", "SOFTWARE", "SAM", "SECURITY", "NTUSER", "USRCLASS", "UNKNOWN")

def detect_hive_type(hive: Hive) -> str:
    root = hive.root()
    kids = {k.name.lower() for k in root.subkeys()}
    emb = (hive.embedded_name or "").upper()
    src = Path(hive.source).name.upper()
    if "sam" in kids or "SAM" in emb or src == "SAM":
        return "SAM"
    if "policy" in kids or "SECURITY" in emb or src == "SECURITY":
        return "SECURITY"
    if kids & {"select", "controlset001", "controlset002"} or "SYSTEM" in emb:
        return "SYSTEM"
    if kids & {"microsoft", "classes"} and "SOFTWARE" in emb:
        return "SOFTWARE"
    if "microsoft" in kids and root.subkey("Microsoft") and root.subkey("Microsoft").subkey("Windows"):
        if not (kids & {"select", "controlset001"}):
            if root.subkey("Software") is not None and root.subkey("Microsoft") is None:
                return "NTUSER"
            if root.subkey("Microsoft") is not None:
                return "SOFTWARE"
            return "NTUSER"
    if "local settings" in kids or "USRCLASS" in emb or "USRCLASS" in src:
        return "USRCLASS"
    if root.subkey("Software") is not None:
        return "NTUSER"
    if root.subkey("Microsoft") is not None:
        return "SOFTWARE"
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
