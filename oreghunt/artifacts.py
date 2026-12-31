from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from .artifact_helpers import ascii_from_bytes, binary_preview, judge, looks_path, rot13, utf16_from_bytes
from .hive_detect import detect_hive_type
from .regf_parser import Hive, RegKey, _u16, _u32, _u64, decode_utf16, plain
from .timeutil import filetime_str

ArtifactFn = Callable[[Hive], List[Dict[str, Any]]]

def _kv_rows(key: Optional[RegKey], artifact: str) -> List[Dict[str, Any]]:
    if key is None:
        return []
    rows = []
    for v in key.values():
        rows.append({
            "artifact": artifact, "key": key.path, "value": v.display_name,
            "type": v.type_name, "data": v.text(400), "raw_size": v.size,
            "timestamp": key.timestamp, "severity": "info",
        })
    return rows

def _subkey_rows(parent: Optional[RegKey], artifact: str) -> List[Dict[str, Any]]:
    if parent is None:
        return []
    rows = []
    for sk in parent.subkeys():
        row: Dict[str, Any] = {
            "artifact": artifact, "key": sk.path, "name": sk.name,
            "timestamp": sk.timestamp, "values": sk.n_values,
            "severity": "info",
        }
        for v in sk.values():
            row["v_" + (v.name or "default")] = v.text(200)
        rows.append(row)
    return rows

def extract_autoruns(hive: Hive) -> List[Dict[str, Any]]:
    paths = [
        r"Microsoft\Windows\CurrentVersion\Run",
        r"Microsoft\Windows\CurrentVersion\RunOnce",
        r"Microsoft\Windows\CurrentVersion\RunOnceEx",
        r"Microsoft\Windows\CurrentVersion\RunServices",
        r"Microsoft\Windows\CurrentVersion\RunServicesOnce",
        r"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        r"Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    ]
    folders = [r"Microsoft\Windows\CurrentVersion\Explorer\Shell Folders", r"Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"]
    rows: List[Dict[str, Any]] = []
    # SOFTWARE hive: Microsoft\… ; NTUSER: Software\Microsoft\…
    roots = []
    if hive.root().subkey("Microsoft"):
        roots.append("")
    if hive.root().subkey("Software"):
        roots.append("Software\\")
    for prefix in roots:
        for p in paths:
            k = hive.open(prefix + p)
            keys = [k] + (k.subkeys() if k and p.endswith("RunOnceEx") else [])
            for r in [row for key in keys for row in _kv_rows(key, "autoruns")]:
                r["location"] = p
                sev, why = judge(str(r.get("data", "")))
                if "\\x00" in r["value"]:
                    sev, why = "high", "its name holds a NUL character, so regedit does not show it"
                r["severity"], r["flag"] = sev or "low", why
                rows.append(r)
        for p in folders:
            for r in _kv_rows(hive.open(prefix + p), "autoruns"):
                # everything in this folder starts at logon
                if r["value"].lower() in ("startup", "common startup"):
                    usual = r["data"].lower().rstrip("\\").endswith("\\start menu\\programs\\startup")
                    r.update(location=p, severity="info" if usual else "high", flag="" if usual else "startup folder was moved")
                    rows.append(r)
    return rows

def extract_services(hive: Hive) -> List[Dict[str, Any]]:
    if detect_hive_type(hive) != "SYSTEM":
        return []
    ccs = hive.current_control_set()
    svc = hive.open(f"{ccs}\\Services")
    if svc is None:
        return []
    rows = []
    for sk in svc.subkeys():
        start = sk.get("Start", None)
        stype = sk.get("Type", None)
        image = sk.get_str("ImagePath")
        display = sk.get_str("DisplayName")
        group = sk.get_str("Group")
        obj = sk.get_str("ObjectName")
        desc = sk.get_str("Description")
        params = sk.subkey("Parameters")
        # svchost.exe only loads this library, so it is what runs
        dll = sk.get_str("ServiceDll") or (params.get_str("ServiceDll") if params else "")
        (sev, flag), (sev2, flag2) = judge(image), judge(dll)
        if sev != "high" and sev2:
            sev, flag = sev2, "ServiceDll " + flag2
        if not sev and image and start in (0, 1, 2) and not looks_path(image) and "\\" not in image:
            sev, flag = "medium", "ImagePath without a folder"
        if start == 4 or not sev:                                   # 4: disabled
            sev = "info"
        rows.append({
            "artifact": "services", "key": sk.path, "name": sk.name,
            "display": display, "image": image, "dll": dll, "start": start, "type": stype,
            "group": group, "object": obj, "description": desc[:120] if desc else "",
            "timestamp": sk.timestamp, "severity": sev, "flag": flag,
        })
    return rows

def extract_winlogon(hive: Hive) -> List[Dict[str, Any]]:
    paths = [
        r"Microsoft\Windows NT\CurrentVersion\Winlogon",
        r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
    ]
    interesting = ("shell", "userinit", "taskman", "notify", "vmapplet",
                   "ginadll", "appsetup", "system", "uihost", "shellapp")
    rows = []
    for p in paths:
        k = hive.open(p)
        if k is None:
            continue
        for v in k.values():
            low = v.name.lower()
            if low in interesting:
                data = v.text(300)
                programs = [x.strip().strip('"').lower() for x in data.split(",") if x.strip().strip('"')]
                usual = {"shell": r"(?:.*\\windows\\|%(?:windir|systemroot)%\\)?explorer\.exe",
                         "userinit": r"(?:.*\\(?:windows|winnt)\\system32\\|%(?:windir|systemroot)%\\system32\\)?userinit\.exe"}.get(low)
                sev, why = judge(data)
                if usual and not all(re.fullmatch(usual, x) for x in programs):
                    sev, why = "critical", "starts more than Windows' own program"
                elif low in ("taskman", "ginadll", "appsetup") and programs:
                    sev, why = sev or "medium", why or "normally not set"
                rows.append({"artifact": "winlogon", "key": k.path, "value": v.display_name,
                             "data": data, "timestamp": k.timestamp, "severity": sev or "info", "flag": why})
        notify = k.subkey("Notify")
        for r in _subkey_rows(notify, "winlogon_notify"):
            rows.append(r)
    return rows

# can be started before anyone has logged on
_LOGON_TOOLS = {"sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe"}

def extract_ifeo(hive: Hive) -> List[Dict[str, Any]]:
    paths = [
        r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    ]
    rows = []
    for p in paths:
        k = hive.open(p)
        if k is None:
            continue
        for sk in k.subkeys():
            dbg = sk.get_str("Debugger")
            gflags = sk.get("GlobalFlag", None)
            sev = "info"
            if dbg:
                sev = "critical" if judge(dbg)[0] == "high" or sk.name.lower() in _LOGON_TOOLS else "high"
            rows.append({"artifact": "ifeo", "key": sk.path, "name": sk.name,
                         "debugger": dbg, "globalflag": gflags,
                         "timestamp": sk.timestamp, "severity": sev})
    return rows

def extract_appinit(hive: Hive) -> List[Dict[str, Any]]:
    paths = [
        r"Microsoft\Windows NT\CurrentVersion\Windows",
        r"Software\Microsoft\Windows NT\CurrentVersion\Windows",
        r"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
    ]
    rows = []
    for p in paths:
        k = hive.open(p)
        if k is None:
            continue
        dlls = k.get_str("AppInit_DLLs")
        load = k.get("LoadAppInit_DLLs", None)
        if dlls or load:
            sev = "high" if dlls and load != 0 else "medium" if dlls else "info"     # 0: the list is not used
            rows.append({"artifact": "appinit", "key": k.path, "value": "AppInit_DLLs",
                         "data": dlls, "load": load, "timestamp": k.timestamp,
                         "severity": sev})
    return rows

# libraries that Windows itself enters there; each one sees passwords
_LSA_OWN = {"", "msv1_0", "kerberos", "negoexts", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "livessp", "scecli", "rassfm"}

def extract_lsa_packages(hive: Hive) -> List[Dict[str, Any]]:
    if detect_hive_type(hive) != "SYSTEM":
        return []
    ccs = hive.current_control_set()
    rows = []
    for path in (f"{ccs}\\Control\\Lsa", f"{ccs}\\Control\\Lsa\\OSConfig"):
        k = hive.open(path)
        for name in ("Authentication Packages", "Security Packages", "Notification Packages"):
            v = k.value(name) if k else None
            if v is None:
                continue
            value = v.value()
            parts = value if isinstance(value, list) else [str(value)]
            odd = [x for x in parts if x.strip('"').strip().lower() not in _LSA_OWN]
            rows.append({"artifact": "lsa_packages", "key": k.path, "value": name,
                         "data": v.text(400), "timestamp": k.timestamp, "severity": "high" if odd else "info",
                         "flag": "not one of Windows' own: " + ", ".join(odd) if odd else ""})
    return rows

def extract_usb(hive: Hive) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    htype = detect_hive_type(hive)
    if htype == "SYSTEM":
        ccs = hive.current_control_set()
        for base in (f"{ccs}\\Enum\\USBSTOR", f"{ccs}\\Enum\\USB"):
            k = hive.open(base)
            if k is None:
                continue
            for device in k.subkeys():
                for inst in device.subkeys():
                    friendly = inst.get_str("FriendlyName") or device.name
                    mfg = inst.get_str("Mfg")
                    service = inst.get_str("Service")
                    parent = inst.get_str("ParentIdPrefix")
                    rows.append({
                        "artifact": "usbstor" if base.endswith("USBSTOR") else "usb_device", "key": inst.path,
                        "device": device.name, "instance": inst.name,
                        "friendly": friendly, "mfg": mfg, "service": service,
                        "parent": parent, "timestamp": inst.timestamp,
                        "severity": "info",
                    })
        md = hive.open(f"{ccs}\\MountedDevices") or hive.open("MountedDevices")
        for r in _kv_rows(md, "mounted_devices"):
            rows.append(r)
    if htype == "SOFTWARE":
        k = hive.open(r"Microsoft\Windows Portable Devices\Devices")
        for r in _subkey_rows(k, "portable_devices"):
            rows.append(r)
    return rows

def _signed(number: Any) -> Any:
    """Minutes west of UTC are negative in the east."""
    return number - (1 << 32) if isinstance(number, int) and number >= 1 << 31 else number

def extract_network(hive: Hive) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    htype = detect_hive_type(hive)
    if htype == "SYSTEM":
        ccs = hive.current_control_set()
        cn = hive.open(f"{ccs}\\Control\\ComputerName\\ComputerName")
        if cn:
            rows.append({"artifact": "computer_name", "key": cn.path,
                         "value": "ComputerName", "data": cn.get_str("ComputerName"),
                         "timestamp": cn.timestamp, "severity": "info"})
        tz = hive.open(f"{ccs}\\Control\\TimeZoneInformation")
        if tz:
            rows.append({"artifact": "timezone", "key": tz.path,
                         "standard": tz.get_str("TimeZoneKeyName") or tz.get_str("StandardName"),
                         "daylight": tz.get_str("DaylightName"),
                         "bias": _signed(tz.get("Bias")),
                         "timestamp": tz.timestamp, "severity": "info"})
        tcp = hive.open(f"{ccs}\\Services\\Tcpip\\Parameters")
        if tcp:
            rows.append({"artifact": "network", "key": tcp.path,
                         "hostname": tcp.get_str("Hostname"),
                         "domain": tcp.get_str("Domain") or tcp.get_str("NV Domain"),
                         "nameserver": tcp.get_str("NameServer"),
                         "timestamp": tcp.timestamp, "severity": "info"})
        ifaces = hive.open(f"{ccs}\\Services\\Tcpip\\Parameters\\Interfaces")
        if ifaces:
            for sk in ifaces.subkeys():
                ip = sk.get("IPAddress") or sk.get("DhcpIPAddress")
                if isinstance(ip, list):
                    ip = ", ".join(ip)
                gw = sk.get("DefaultGateway") or sk.get("DhcpDefaultGateway")
                if isinstance(gw, list):
                    gw = ", ".join(gw)
                if ip or gw:
                    rows.append({"artifact": "network_iface", "key": sk.path,
                                 "guid": sk.name, "ip": str(ip or ""),
                                 "gateway": str(gw or ""),
                                 "dhcp": sk.get_str("DhcpServer"),
                                 "timestamp": sk.timestamp, "severity": "info"})
    return rows

def extract_software(hive: Hive) -> List[Dict[str, Any]]:
    if detect_hive_type(hive) not in ("SOFTWARE", "NTUSER"):
        return []
    paths = [
        r"Microsoft\Windows\CurrentVersion\Uninstall",
        r"Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
    ]
    rows = []
    for p in paths:
        k = hive.open(p)
        if k is None:
            continue
        for sk in k.subkeys():
            name = sk.get_str("DisplayName") or sk.name
            ver = sk.get_str("DisplayVersion")
            pub = sk.get_str("Publisher")
            loc = sk.get_str("InstallLocation")
            src = sk.get_str("InstallSource")
            date = sk.get_str("InstallDate")
            uninst = sk.get_str("UninstallString")
            rows.append({"artifact": "software", "key": sk.path, "name": name,
                         "version": ver, "publisher": pub, "location": loc,
                         "source": src, "install_date": date, "uninstall": uninst,
                         "timestamp": sk.timestamp, "severity": "info"})
    return rows

def extract_userassist(hive: Hive) -> List[Dict[str, Any]]:
    """Decode NTUSER UserAssist entries."""
    if detect_hive_type(hive) != "NTUSER":
        return []
    base = hive.open(r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist")
    if base is None:
        return []
    rows = []
    for guid_key in base.subkeys():
        count = guid_key.subkey("Count")
        if count is None:
            continue
        for v in count.values():
            name = rot13(v.name)
            raw = v.raw()
            run_count = 0
            last_run = ""
            if len(raw) >= 16:
                if len(raw) >= 72:
                    run_count = _u32(raw, 4)
                    last_run = filetime_str(_u64(raw, 60))
                else:                               # Windows XP begins to count at 5
                    run_count = max(0, _u32(raw, 4) - 5)
                    last_run = filetime_str(_u64(raw, 8))
            if name.upper().startswith("UEME_CTL"):
                continue
            sev = "medium" if judge(name)[0] else "info"
            rows.append({"artifact": "userassist", "key": count.path,
                         "guid": guid_key.name, "name": name, "raw_name": v.name,
                         "run_count": run_count, "last_run": last_run,
                         "timestamp": last_run or count.timestamp, "severity": sev})
    return rows

def _shim_entries(raw: bytes, start: int, win10: bool) -> List[Dict[str, Any]]:
    """Windows 8 and later: one record after the other, each with a mark and its size."""
    out: List[Dict[str, Any]] = []
    pos, mark = start, raw[start:start + 4]
    while pos + 14 <= len(raw) and raw[pos:pos + 4] == mark:
        size = _u32(raw, pos + 8)
        entry = raw[pos + 12:pos + 12 + size]
        plen = _u16(entry, 0)
        at = 2 + plen
        if not win10:                           # name of an app package, then two fields of flags
            at += 2 + _u16(entry, at) + 8
        if plen and at + 8 <= len(entry):
            out.append({"path": decode_utf16(entry[2:2 + plen]), "last_modified": filetime_str(_u64(entry, at)),
                        "format": "win10" if win10 else "win8" if mark == b"00ts" else "win8.1"})
        pos += 12 + size
    return out

def _shim_table(raw: bytes, start: int, sizes: Tuple[int, int], label: str) -> List[Dict[str, Any]]:
    """Windows 2003 to 7: a table whose records point to the paths; 64-bit ones have a gap before the pointer."""
    out: List[Dict[str, Any]] = []
    wide = _u16(raw, start + 2) - _u16(raw, start) == 2 and _u32(raw, start + 4) == 0
    step = sizes[wide]
    for i in range(min(_u32(raw, 4), (len(raw) - start) // step)):
        e = start + i * step
        plen, poff = _u16(raw, e), _u64(raw, e + 8) if wide else _u32(raw, e + 4)
        if plen and poff + plen <= len(raw):
            out.append({"path": decode_utf16(raw[poff:poff + plen]), "last_modified": filetime_str(_u64(raw, e + (16 if wide else 8))),
                        "format": f"{label}-{'x64' if wide else 'x86'}"})
    return out

def parse_appcompat_cache(raw: bytes) -> List[Dict[str, Any]]:
    """Parse AppCompatCache / ShimCache."""
    out: List[Dict[str, Any]] = []
    if len(raw) < 16:
        return out
    sig = _u32(raw, 0)
    if sig == 0xBADC0FEE:
        out = _shim_table(raw, 128, (32, 48), "win7")
    elif sig == 0xBADC0FFE:
        out = _shim_table(raw, 8, (24, 32), "win2003")
    elif sig == 0xDEADBEEF:
        for pos in range(400, len(raw) - 551, 552):
            path = decode_utf16(raw[pos:pos + 528])
            if path:
                out.append({"path": path, "last_modified": filetime_str(_u64(raw, pos + 528)), "format": "xp"})
    else:
        for start, win10 in ((0x30, True), (0x34, True), (0x80, False)):
            if raw[start:start + 4] in (b"10ts", b"00ts"):
                out = _shim_entries(raw, start, win10)
                break
    if out:
        return out
    for s in utf16_from_bytes(raw, 6):
        if looks_path(s) or s.startswith("\\"):
            out.append({"path": s, "last_modified": "", "format": "string-scan"})
    return out

def extract_shimcache(hive: Hive) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    htype = detect_hive_type(hive)
    candidates: List[Tuple[str, Optional[RegKey]]] = []
    if htype == "SYSTEM":
        ccs = hive.current_control_set()
        candidates.append((f"{ccs}\\Control\\Session Manager\\AppCompatCache",
                           hive.open(f"{ccs}\\Control\\Session Manager\\AppCompatCache")))
        candidates.append((f"{ccs}\\Control\\Session Manager\\AppCompatibility",
                           hive.open(f"{ccs}\\Control\\Session Manager\\AppCompatibility")))
    for path, k in candidates:
        if k is None:
            continue
        for vname in ("AppCompatCache", "AppCompatibility", "CacheStorage"):
            v = k.value(vname)
            if v is None:
                continue
            for ent in parse_appcompat_cache(v.raw()):
                sev = "medium" if judge(ent["path"])[0] == "high" else "info"      # Windows lists its own helpers here
                rows.append({"artifact": "shimcache", "key": path, "value": vname,
                             "path": ent["path"], "last_modified": ent["last_modified"],
                             "format": ent["format"], "timestamp": ent["last_modified"] or k.timestamp,
                             "severity": sev})
    return rows

def extract_shellbags(hive: Hive) -> List[Dict[str, Any]]:
    htype = detect_hive_type(hive)
    paths = []
    if htype == "USRCLASS":
        paths = [r"Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
                 r"Local Settings\Software\Microsoft\Windows\Shell\Bags"]
    elif htype == "NTUSER":
        paths = [r"Software\Microsoft\Windows\Shell\BagMRU",
                 r"Software\Microsoft\Windows\Shell\Bags",
                 r"Software\Microsoft\Windows\ShellNoRoam\BagMRU"]
    rows: List[Dict[str, Any]] = []
    for p in paths:
        k = hive.open(p)
        if k is None:
            continue
        rows.append({"artifact": "shellbags", "key": k.path, "name": k.name,
                     "subkeys": k.n_subkeys, "values": k.n_values,
                     "timestamp": k.timestamp, "severity": "info"})
        if "BagMRU" not in p:
            continue
        stack = [k]
        seen = set()
        while stack:
            node = stack.pop()
            if node.offset in seen:
                continue
            seen.add(node.offset)
            for v in node.values():
                if not v.name.isdigit():
                    continue
                raw = v.raw()
                strings = utf16_from_bytes(raw, 3) + ascii_from_bytes(raw, 3)
                name = next((s for s in strings if s), "")
                rows.append({"artifact": "shellbags", "key": node.path, "slot": v.name,
                             "name": name, "timestamp": node.timestamp, "severity": "info",
                             "preview": binary_preview(raw, 40)})
            stack.extend(node.subkeys())
    return rows

def extract_recentdocs(hive: Hive) -> List[Dict[str, Any]]:
    if detect_hive_type(hive) != "NTUSER":
        return []
    k = hive.open(r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs")
    if k is None:
        return []
    rows: List[Dict[str, Any]] = []
    nodes = [k] + k.subkeys()
    for node in nodes:
        ext = "*" if node is k else node.name
        for v in node.values():
            if v.name in ("MRUListEx", "MRUList"):
                continue
            rows.append({"artifact": "recentdocs", "key": node.path, "ext": ext,
                         "slot": v.name, "name": decode_utf16(v.raw()) if v.raw() else "",
                         "timestamp": node.timestamp, "severity": "info"})
    return rows

def extract_typed_urls(hive: Hive) -> List[Dict[str, Any]]:
    if detect_hive_type(hive) != "NTUSER":
        return []
    rows = []
    for p, art in (
        (r"Software\Microsoft\Internet Explorer\TypedURLs", "typed_urls"),
        (r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths", "typed_paths"),
        (r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU", "run_mru"),
    ):
        k = hive.open(p)
        for r in _kv_rows(k, art):
            data = str(r.get("data", ""))
            if any(x in data.lower() for x in ("pastebin.", "raw.githubusercontent", "ngrok", "duckdns.")):
                r["severity"] = "high"
            elif judge(data)[0]:
                r["severity"] = judge(data)[0]
            rows.append(r)
    return rows

def extract_rdp(hive: Hive) -> List[Dict[str, Any]]:
    if detect_hive_type(hive) != "NTUSER":
        return []
    rows = []
    k = hive.open(r"Software\Microsoft\Terminal Server Client\Default")
    for r in _kv_rows(k, "rdp_mru"):
        rows.append(r)
    servers = hive.open(r"Software\Microsoft\Terminal Server Client\Servers")
    if servers:
        for sk in servers.subkeys():
            rows.append({"artifact": "rdp_servers", "key": sk.path, "host": sk.name,
                         "username": sk.get_str("UsernameHint"),
                         "timestamp": sk.timestamp, "severity": "info"})
    return rows

def extract_sam_users(hive: Hive) -> List[Dict[str, Any]]:
    """SAM account metadata only, no password hashes."""
    if detect_hive_type(hive) != "SAM":
        return []
    users = hive.open(r"SAM\Domains\Account\Users")
    if users is None:
        # sometimes root is already SAM
        users = hive.open(r"Domains\Account\Users")
    if users is None:
        return []
    names_key = users.subkey("Names")
    rid_to_name: Dict[int, str] = {}
    if names_key:
        for sk in names_key.subkeys():
            # default value type encodes RID
            for v in sk.values():
                if not v.name:  # default
                    rid = v.vtype  # RID stored in type field historically
                    if rid:
                        rid_to_name[rid] = sk.name
            # also try class name
            cn = sk.class_name()
            if cn.isdigit():
                rid_to_name[int(cn)] = sk.name
    rows = []
    for sk in users.subkeys():
        if sk.name.upper() == "NAMES" or not all(c in "0123456789ABCDEF" for c in sk.name.upper()):
            continue
        try:
            rid = int(sk.name, 16)
        except ValueError:
            continue
        name = rid_to_name.get(rid, "")
        f = sk.value("F")
        last_logon = last_pwd = acct_expires = ""
        flags = 0
        logon_count = 0
        if f is not None and len(f.raw()) >= 0x44:
            raw = f.raw()
            last_logon = filetime_str(_u64(raw, 8))
            last_pwd = filetime_str(_u64(raw, 24))
            acct_expires = filetime_str(_u64(raw, 32))
            flags = _u16(raw, 0x38)
            logon_count = _u16(raw, 0x42)
        flag_bits = []
        for bit, label in ((0x0001, "Disabled"), (0x0002, "HomeDirRequired"),
                           (0x0004, "PasswordNotRequired"), (0x0008, "TempDuplicate"),
                           (0x0010, "NormalAccount"), (0x0040, "InterdomainTrust"),
                           (0x0080, "WorkstationTrust"), (0x0100, "ServerTrust"),
                           (0x0200, "DontExpirePassword"), (0x0400, "AccountAutoLocked"),
                           (0x1000, "SmartcardRequired")):
            if flags & bit:
                flag_bits.append(label)
        v = sk.value("V")
        if not name and v is not None and len(v.raw()) > 0xCC:
            # V structure contains offset/length pairs for username
            vr = v.raw()
            # username: offset at 0x0C relative to 0xCC, length at 0x10
            try:
                uoff = _u32(vr, 0x0C) + 0xCC
                ulen = _u32(vr, 0x10)
                if ulen and uoff + ulen <= len(vr):
                    name = decode_utf16(vr[uoff:uoff + ulen])
            except Exception:
                pass
        sev = "info"
        if "Disabled" not in flag_bits and "PasswordNotRequired" in flag_bits or "AccountAutoLocked" in flag_bits:
            sev = "high"
        rows.append({"artifact": "sam_users", "key": sk.path, "rid": rid, "name": name,
                     "flags": flags, "flag_names": ", ".join(flag_bits),
                     "last_logon": last_logon, "last_password_set": last_pwd,
                     "account_expires": acct_expires, "logon_count": logon_count,
                     "timestamp": last_logon or sk.timestamp, "severity": sev,
                     "note": "metadata only — password hashes are NOT extracted"})
    return rows

def extract_lsa_secrets(hive: Hive) -> List[Dict[str, Any]]:
    """Flag presence of LSA secrets — do NOT decrypt."""
    if detect_hive_type(hive) != "SECURITY":
        return []
    secrets = hive.open("Policy" + chr(92) + "Secrets")
    if secrets is None:
        pol_root = hive.open("Policy")
        secrets = pol_root.subkey("Secrets") if pol_root else None
    if secrets is None:
        return [{"artifact": "lsa_secrets", "key": "Policy" + chr(92) + "Secrets",
                 "present": False, "count": 0, "severity": "info",
                 "note": "no Secrets key — cannot confirm LSA secret storage"}]
    names = [sk.name for sk in secrets.subkeys()]
    rows = [{"artifact": "lsa_secrets", "key": secrets.path, "present": True,
             "count": len(names), "names": ", ".join(names[:40]),
             "timestamp": secrets.timestamp, "severity": "info",
             "note": "presence only — ORegHunt does NOT decrypt LSA secrets"}]
    # $MACHINE.ACC, NL$KM and DPAPI_SYSTEM are on every computer
    for n in names:
        sev = "high" if n.lower() == "defaultpassword" else "medium" if n.upper().startswith("_SC_") else "info"
        rows.append({"artifact": "lsa_secret_name",
                     "key": secrets.path + chr(92) + n,
                     "name": n, "severity": sev,
                     "note": "name disclosed; value not read/decrypted"})
    return rows

def extract_persistence_misc(hive: Hive) -> List[Dict[str, Any]]:
    """Persistence locations that Windows itself uses too: only what differs from its own entries stands out."""
    rows: List[Dict[str, Any]] = []
    htype = detect_hive_type(hive)

    def add(art: str, tech: str, key: RegKey, sev: str, **more: Any) -> None:
        rows.append({"artifact": art, "key": key.path, **more, "timestamp": key.timestamp, "severity": sev or "info", "technique": tech})

    def library(data: str) -> str:
        """Windows enters its own helper libraries without a folder."""
        return judge(data)[0] or ("medium" if "\\" in data and not re.match(r"(?:[a-z]:\\windows|%(?:windir|systemroot)%)\\system32\\", data, re.I) else "")

    def each(path: str, art: str, tech: str) -> None:
        k = hive.open(path)
        for sk in k.subkeys() if k else []:
            data = " ".join(v.text(200) for v in sk.values() if v.name.lower() in ("driver", "") and v.vtype in (1, 2))
            add(art, tech, sk, library(data) if art == "print_monitors" else "", name=sk.name, data=data)

    def present(path: str, art: str, tech: str, wanted: Tuple[str, ...] = ()) -> None:
        """Keys and values that an ordinary system does not have."""
        k = hive.open(path)
        for v in k.values() if k else []:
            if v.text(300) and (not wanted or v.name.lower() in wanted):
                add(art, tech, k, "high", value=v.display_name, data=v.text(300))

    if htype == "SOFTWARE":
        for p in ("", "Wow6432Node\\"):
            each(p + r"Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", "bho", "T1176")
            k = hive.open(p + r"Microsoft\Active Setup\Installed Components")
            for sk in k.subkeys() if k else []:
                stub = sk.get_str("StubPath")
                if stub:
                    add("active_setup", "T1547.014", sk, judge(stub)[0], name=sk.get_str("DisplayName") or sk.name, stub=stub)
        each(r"Microsoft\Windows\CurrentVersion\Authentication\Credential Providers", "cred_providers", "T1547")
        k = hive.open(r"Microsoft\Windows NT\CurrentVersion\SilentProcessExit")
        for sk in k.subkeys() if k else []:
            if sk.get_str("MonitorProcess"):
                add("silent_exit", "T1546.012", sk, "high", name=sk.name, data=sk.get_str("MonitorProcess"))
        k = hive.open(r"Microsoft\NetSh")
        for v in k.values() if k else []:
            add("netsh_helper", "T1546.007", k, library(v.text(200)), value=v.display_name, data=v.text(200))
        present(r"Microsoft\Office Test\Special\Perf", "office_test", "T1137.002")
        present(r"Microsoft\Command Processor", "cmd_autorun", "T1546", ("autorun",))
    if htype == "SYSTEM":
        ccs = hive.current_control_set()
        each(f"{ccs}\\Control\\Print\\Monitors", "print_monitors", "T1547.010")
        each(f"{ccs}\\Control\\SafeBoot\\Minimal", "safeboot", "T1562")
        k = hive.open(f"{ccs}\\Control\\Print\\Environments")
        for env in k.subkeys() if k else []:
            procs = env.subkey("Print Processors")
            for sk in procs.subkeys() if procs else []:
                add("print_env", "T1547.012", sk, library(sk.get_str("Driver")), name=sk.name, data=sk.get_str("Driver"))
        for part in ("Protocol_Catalog9", "NameSpace_Catalog5"):
            k = hive.open(f"{ccs}\\Services\\WinSock2\\Parameters\\{part}\\Catalog_Entries")
            for sk in k.subkeys() if k else []:
                item = sk.value("PackedCatalogItem")
                data = sk.get_str("LibraryPath") or (item.raw().split(b"\0")[0].decode("latin-1") if item else "")
                add("winsock", "T1546", sk, library(data), name=sk.name, data=plain(data))
        boot = hive.open(f"{ccs}\\Control\\Session Manager")
        if boot:
            for vname, usual in (("BootExecute", {"autocheck autochk *", "autocheck autochk /k:c *"}), ("SetupExecute", set()), ("Execute", set())):
                v = boot.value(vname)
                value = v.value() if v else []
                odd = [x for x in (value if isinstance(value, list) else [str(value)]) if x and x.lower() not in usual]
                if v:
                    add("session_manager", "T1546", boot, "high" if odd else "", value=vname, data=v.text(300))
        present(f"{ccs}\\Control\\Session Manager\\AppCertDlls", "appcert", "T1546.009")
    if htype == "NTUSER":
        present(r"Environment", "logon_script", "T1037.001", ("userinitmprlogonscript",))
        present(r"Software\Microsoft\Command Processor", "cmd_autorun", "T1546", ("autorun",))
        present(r"Software\Microsoft\Office Test\Special\Perf", "office_test", "T1137.002")
        k = hive.open(r"Software\Microsoft\Windows\CurrentVersion\Policies\System")
        for v in k.values() if k else []:
            add("user_policies", "T1112", k, "", value=v.display_name, data=v.text(200))
        desk = hive.open(r"Control Panel\Desktop")
        scr = desk.get_str("SCRNSAVE.EXE") if desk else ""
        if scr:
            add("screensaver", "T1546.002", desk, library(scr), value="SCRNSAVE.EXE", data=scr, active=desk.get_str("ScreenSaveActive"))
    return rows

# value that weakens Windows → (from which number on, or exactly this one, severity)
_WEAK: Dict[str, Tuple[Callable[[int], bool], str]] = {
    "enablelua": (lambda n: n == 0, "high"),
    "consentpromptbehavioradmin": (lambda n: n == 0, "medium"),
    "localaccounttokenfilterpolicy": (lambda n: n == 1, "medium"),
    "tamperprotection": (lambda n: n in (0, 4), "medium"),
}

def extract_security_settings(hive: Hive) -> List[Dict[str, Any]]:
    """Defender, UAC, firewall and remote desktop."""
    rows: List[Dict[str, Any]] = []
    htype = detect_hive_type(hive)
    if htype == "SOFTWARE":
        paths = [(base + sub, art) for base, art in ((r"Microsoft\Windows Defender", "defender"), (r"Policies\Microsoft\Windows Defender", "defender_policy"))
                 for sub in ("", r"\Real-Time Protection", r"\Features")] + [(r"Microsoft\Windows\CurrentVersion\Policies\System", "uac")]
        for p, art in paths:
            k = hive.open(p)
            for v in k.values() if k else []:
                number, low = v.value(), v.name.lower()
                sev = "info"
                if isinstance(number, int):
                    if art != "uac" and low.startswith("disable") and number == 1:
                        sev = "high" if low in ("disableantispyware", "disableantivirus", "disablerealtimemonitoring", "disablebehaviormonitoring",
                                                "disableioavprotection", "disableonaccessprotection", "disablescriptscanning") else "medium"
                    elif low in _WEAK and _WEAK[low][0](number):
                        sev = _WEAK[low][1]
                rows.append({"artifact": art, "key": k.path, "value": v.display_name,
                             "data": v.text(200), "timestamp": k.timestamp, "severity": sev})
    if htype == "SYSTEM":
        ccs = hive.current_control_set()
        term = hive.open(f"{ccs}\\Control\\Terminal Server")
        fdeny = term.get("fDenyTSConnections", None) if term else None
        if fdeny is not None:
            rows.append({"artifact": "rdp_config", "key": term.path,
                         "value": "fDenyTSConnections", "data": str(fdeny),
                         "enabled": fdeny == 0, "timestamp": term.timestamp,
                         "severity": "medium" if fdeny == 0 else "info"})
        fw = hive.open(f"{ccs}\\Services\\SharedAccess\\Parameters\\FirewallPolicy")
        for sk in fw.subkeys() if fw else []:
            en = sk.get("EnableFirewall", None)
            if en is not None:
                rows.append({"artifact": "firewall", "key": sk.path, "name": sk.name, "value": "EnableFirewall", "data": str(en),
                             "enable": en, "timestamp": sk.timestamp, "severity": "medium" if en == 0 else "info"})
    return rows

ARTIFACT_REGISTRY: Dict[str, Tuple[str, ArtifactFn]] = {
    "autoruns":        ("Run / RunOnce persistence keys", extract_autoruns),
    "services":        ("Windows services (SYSTEM hive)", extract_services),
    "winlogon":        ("Winlogon Shell / Userinit / Notify", extract_winlogon),
    "ifeo":            ("Image File Execution Options debuggers", extract_ifeo),
    "appinit":         ("AppInit_DLLs", extract_appinit),
    "lsa_packages":    ("LSA authentication / security packages", extract_lsa_packages),
    "usb":             ("USBSTOR / MountedDevices / Portable Devices", extract_usb),
    "network":         ("ComputerName / TimeZone / TCPIP", extract_network),
    "software":        ("Installed software (Uninstall keys)", extract_software),
    "userassist":      ("UserAssist (ROT13) execution history", extract_userassist),
    "shimcache":       ("AppCompatCache / ShimCache", extract_shimcache),
    "shellbags":       ("ShellBags / BagMRU folder access", extract_shellbags),
    "recentdocs":      ("RecentDocs MRU", extract_recentdocs),
    "typed":           ("TypedURLs / TypedPaths / RunMRU", extract_typed_urls),
    "rdp":             ("RDP MRU and saved servers", extract_rdp),
    "sam":             ("SAM user accounts (metadata only)", extract_sam_users),
    "lsa_secrets":     ("SECURITY LSA secrets presence (no decrypt)", extract_lsa_secrets),
    "persistence":     ("Misc persistence (Active Setup, screensaver, …)", extract_persistence_misc),
    "security":        ("Defender / UAC / Firewall / RDP flags", extract_security_settings),
}

_U, _W, _S = ("NTUSER",), ("SOFTWARE", "NTUSER"), ("SYSTEM",)
ARTIFACT_HIVES: Dict[str, Tuple[str, ...]] = {
    "autoruns": _W, "services": _S, "winlogon": _W, "ifeo": _W, "appinit": _W, "lsa_packages": _S,
    "usb": ("SYSTEM", "SOFTWARE"), "network": _S, "software": _W, "userassist": _U, "shimcache": _S,
    "shellbags": ("NTUSER", "USRCLASS"), "recentdocs": _U, "typed": _U, "rdp": _U, "sam": ("SAM",),
    "lsa_secrets": ("SECURITY",), "persistence": ("SOFTWARE", "SYSTEM", "NTUSER"), "security": ("SOFTWARE", "SYSTEM"),
}

def none_found(hive: Hive, name: str) -> str:
    """An empty list has two reasons, and only one says something about the computer."""
    htype = detect_hive_type(hive)
    if htype not in ARTIFACT_HIVES[name]:
        return f"({name}: kept in a hive of type {' or '.join(ARTIFACT_HIVES[name])}, this one is {htype})"
    return f"(no {name} artifacts found)"

def list_artifacts() -> List[Tuple[str, str]]:
    return [(k, v[0]) for k, v in ARTIFACT_REGISTRY.items()]

def run_artifact(hive: Hive, name: str) -> List[Dict[str, Any]]:
    key = name.lower().strip()
    if key not in ARTIFACT_REGISTRY:
        raise ValueError(f"unknown artifact '{name}'. Use --list-artifacts.")
    return plain(ARTIFACT_REGISTRY[key][1](hive))

def run_all_artifacts(hive: Hive) -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {}
    for name, (_desc, fn) in ARTIFACT_REGISTRY.items():
        try:
            out[name] = plain(fn(hive))
        except Exception as e:
            hive.anomaly(f"artifact '{name}' failed: {e}")
            out[name] = []
    return out
