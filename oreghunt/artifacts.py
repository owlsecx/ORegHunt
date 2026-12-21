from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple

from .artifact_helpers import ascii_from_bytes, binary_preview, looks_lolbin, looks_path, looks_suspicious_path, rot13, utf16_from_bytes
from .hive_detect import detect_hive_type
from .regf_parser import Hive, RegKey, _u16, _u32, _u64, decode_utf16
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
        r"Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
        r"Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
    ]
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
            for r in _kv_rows(k, "autoruns"):
                r["location"] = p
                data = str(r.get("data", ""))
                if looks_suspicious_path(data) or looks_lolbin(data):
                    r["severity"] = "high"
                    r["flag"] = "suspicious path / LOLBin"
                elif looks_path(data):
                    r["severity"] = "medium"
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
        sev = "info"
        flag = ""
        if isinstance(start, int) and start in (0, 1, 2):  # boot/system/auto
            if looks_suspicious_path(image) or looks_lolbin(image):
                sev, flag = "high", "suspicious auto-start service"
            elif image and not looks_path(image) and "\\" not in image:
                sev, flag = "medium", "relative / short ImagePath"
            else:
                sev = "low"
        rows.append({
            "artifact": "services", "key": sk.path, "name": sk.name,
            "display": display, "image": image, "start": start, "type": stype,
            "group": group, "object": obj, "description": desc[:120] if desc else "",
            "timestamp": sk.timestamp, "severity": sev, "flag": flag,
        })
    return rows

def extract_winlogon(hive: Hive) -> List[Dict[str, Any]]:
    paths = [
        r"Microsoft\Windows NT\CurrentVersion\Winlogon",
        r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
    ]
    interesting = ("Shell", "Userinit", "Taskman", "Notify", "VmApplet",
                   "GinaDLL", "AppSetup", "System", "UIHost", "ShellApp")
    rows = []
    for p in paths:
        k = hive.open(p)
        if k is None:
            continue
        for v in k.values():
            if v.name in interesting or not v.name:
                data = v.text(300)
                sev = "info"
                if v.name in ("Shell", "Userinit") and looks_suspicious_path(data):
                    sev = "critical"
                elif v.name in ("Shell", "Userinit") and data and "explorer.exe" not in data.lower() and "userinit.exe" not in data.lower():
                    sev = "high"
                rows.append({"artifact": "winlogon", "key": k.path, "value": v.display_name,
                             "data": data, "timestamp": k.timestamp, "severity": sev})
        notify = k.subkey("Notify")
        for r in _subkey_rows(notify, "winlogon_notify"):
            rows.append(r)
    return rows

def extract_ifeo(hive: Hive) -> List[Dict[str, Any]]:
    paths = [
        r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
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
                sev = "critical" if looks_suspicious_path(dbg) or looks_lolbin(dbg) else "high"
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
            sev = "high" if dlls else "info"
            rows.append({"artifact": "appinit", "key": k.path, "value": "AppInit_DLLs",
                         "data": dlls, "load": load, "timestamp": k.timestamp,
                         "severity": sev})
    return rows

def extract_lsa_packages(hive: Hive) -> List[Dict[str, Any]]:
    if detect_hive_type(hive) != "SYSTEM":
        return []
    ccs = hive.current_control_set()
    rows = []
    k = hive.open(f"{ccs}\\Control\\Lsa")
    if k is None:
        return rows
    for name in ("Authentication Packages", "Security Packages",
                 "Notification Packages", "PackageName"):
        v = k.value(name)
        if v is None:
            continue
        data = v.text(400)
        sev = "medium" if looks_path(data) or ".dll" in data.lower() else "info"
        if looks_suspicious_path(data):
            sev = "high"
        rows.append({"artifact": "lsa_packages", "key": k.path, "value": name,
                     "data": data, "timestamp": k.timestamp, "severity": sev})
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
                        "artifact": "usbstor", "key": inst.path,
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
                         "standard": tz.get_str("StandardName"),
                         "daylight": tz.get_str("DaylightName"),
                         "bias": tz.get("Bias"),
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
    """Decode NTUSER UserAssist entries ."""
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
                else:
                    run_count = _u32(raw, 4) if len(raw) >= 8 else 0
                    last_run = filetime_str(_u64(raw, 8)) if len(raw) >= 16 else ""
            sev = "medium" if looks_suspicious_path(name) or looks_lolbin(name) else "info"
            rows.append({"artifact": "userassist", "key": count.path,
                         "guid": guid_key.name, "name": name, "raw_name": v.name,
                         "run_count": run_count, "last_run": last_run,
                         "timestamp": last_run or count.timestamp, "severity": sev})
    return rows

def parse_appcompat_cache(raw: bytes) -> List[Dict[str, Any]]:
    """Parse AppCompatCache / ShimCache ."""
    out: List[Dict[str, Any]] = []
    if len(raw) < 8:
        return out
    if raw[:4] in (b"10ts", b"00ts"):
        pos = 0
        while pos + 12 < len(raw):
            if raw[pos:pos + 4] not in (b"10ts", b"00ts"):
                pos += 4
                continue
            esize = _u32(raw, pos + 8)
            if esize < 20 or esize > 0x10000 or pos + 12 + esize > len(raw) + 12:
                pos += 4
                continue
            body = raw[pos + 12:pos + 12 + esize]
            if len(body) < 14:
                pos += 4
                continue
            plen = _u16(body, 0)
            if plen == 0 or plen > len(body) - 10 or plen % 2:
                pos += 4
                continue
            path = decode_utf16(body[2:2 + plen])
            ft = _u64(body, 2 + plen + 2) if len(body) >= 2 + plen + 10 else 0
            out.append({"path": path, "last_modified": filetime_str(ft),
                        "format": raw[pos:pos + 4].decode("ascii", "replace")})
            pos += 12 + esize
        return out
    sig = _u32(raw, 0)
    if sig in (0xBADC0FFE, 0xBADC0FEE):
        nent = _u32(raw, 4) if len(raw) >= 8 else 0
        hdr = 128
        if len(raw) >= hdr + 48 and 0 < _u16(raw, hdr) < 520:
            for i in range(min(nent or 1024, (len(raw) - hdr) // 48)):
                e = hdr + i * 48
                if e + 48 > len(raw):
                    break
                plen = _u16(raw, e)
                poff = _u64(raw, e + 8)
                ft = _u64(raw, e + 16)
                if poff + plen <= len(raw) and 0 < plen < 520 and plen % 2 == 0:
                    out.append({"path": decode_utf16(raw[poff:poff + plen]),
                                "last_modified": filetime_str(ft), "format": "win7-x64"})
            if out:
                return out
    if raw[:4] in (b"0.1\x00", b"1.1\x00", b"0.2\x00", b"1.2\x00"):
        pos = 400
        while pos + 552 <= len(raw) and len(out) < 1024:
            path = decode_utf16(raw[pos:pos + 528])
            ft = _u64(raw, pos + 528)
            if path and ("\\" in path or path.startswith("\\")):
                out.append({"path": path, "last_modified": filetime_str(ft), "format": "xp"})
            pos += 552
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
                sev = "medium" if looks_suspicious_path(ent["path"]) or looks_lolbin(ent["path"]) else "info"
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
        while stack and len(rows) < 400:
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
            if looks_suspicious_path(data) or data.lower().startswith(("http://", "ftp://", "file://")):
                if any(x in data.lower() for x in ("pastebin", "raw.githubusercontent", "ngrok", "duckdns")):
                    r["severity"] = "high"
                elif looks_suspicious_path(data):
                    r["severity"] = "medium"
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
    """SAM account metadata only — NO ha."""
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
            if len(raw) >= 0x46:
                flags = _u16(raw, 0x38) if len(raw) > 0x38 else 0
                # try common flag offset 0x34
                flags = _u16(raw, 0x34)
                logon_count = _u16(raw, 0x42) if len(raw) > 0x44 else 0
        flag_bits = []
        for bit, label in ((0x0001, "Disabled"), (0x0002, "HomeDirRequired"),
                           (0x0004, "PasswordNotRequired"), (0x0008, "TempDuplicate"),
                           (0x0010, "NormalAccount"), (0x0040, "InterdomainTrust"),
                           (0x0080, "WorkstationTrust"), (0x0100, "ServerTrust"),
                           (0x0200, "DontExpirePassword"), (0x0800, "AccountAutoLocked"),
                           (0x1000, "PasswordExpired")):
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
        sev = "medium" if "Disabled" not in flag_bits and rid >= 1000 else "info"
        if "PasswordNotRequired" in flag_bits or "DontExpirePassword" in flag_bits:
            sev = "medium"
        if "AccountAutoLocked" in flag_bits:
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
             "timestamp": secrets.timestamp, "severity": "medium" if names else "info",
             "note": "presence only — ORegHunt does NOT decrypt LSA secrets"}]
    hot = {"$MACHINE.ACC", "NL$KM", "DPAPI_SYSTEM", "DefaultPassword"}
    for n in names:
        sev = "high" if n.upper() in hot or n.startswith("_SC_") else "info"
        rows.append({"artifact": "lsa_secret_name",
                     "key": secrets.path + chr(92) + n,
                     "name": n, "severity": sev,
                     "note": "name disclosed; value not read/decrypted"})
    return rows

def extract_persistence_misc(hive: Hive) -> List[Dict[str, Any]]:
    """Additional persistence locations ."""
    rows: List[Dict[str, Any]] = []
    htype = detect_hive_type(hive)
    checks: List[Tuple[str, str, str]] = []  # path, artifact, technique
    if htype in ("SOFTWARE",):
        checks.extend([
            (r"Microsoft\Windows NT\CurrentVersion\Windows", "appcert", "T1546.009"),
            (r"Microsoft\Windows NT\CurrentVersion\SilentProcessExit", "silent_exit", "T1546.012"),
            (r"Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", "bho", "T1176"),
            (r"Microsoft\Office\Test\Special\Perf", "office_test", "T1137.002"),
            (r"Microsoft\NetSh", "netsh_helper", "T1546.007"),
            (r"Microsoft\Windows\CurrentVersion\Authentication\Credential Providers", "cred_providers", "T1547"),
        ])
        # Active Setup
        for p in (r"Microsoft\Active Setup\Installed Components",
                  r"Wow6432Node\Microsoft\Active Setup\Installed Components"):
            k = hive.open(p)
            if k:
                for sk in k.subkeys():
                    stub = sk.get_str("StubPath")
                    if stub:
                        sev = "high" if looks_suspicious_path(stub) or looks_lolbin(stub) else "medium"
                        rows.append({"artifact": "active_setup", "key": sk.path,
                                     "name": sk.get_str("DisplayName") or sk.name,
                                     "stub": stub, "timestamp": sk.timestamp,
                                     "severity": sev, "technique": "T1547.014"})
    if htype == "SYSTEM":
        ccs = hive.current_control_set()
        checks.extend([
            (f"{ccs}\\Control\\Print\\Monitors", "print_monitors", "T1547.010"),
            (f"{ccs}\\Control\\Print\\Environments", "print_env", "T1547.012"),
            (f"{ccs}\\Control\\Session Manager", "session_manager", "T1546"),
            (f"{ccs}\\Control\\Lsa\\OSConfig", "lsa_osconfig", "T1547.002"),
            (f"{ccs}\\Control\\SafeBoot", "safeboot", "T1562"),
            (f"{ccs}\\Services\\WinSock2\\Parameters\\Protocol_Catalog9\\Catalog_Entries", "winsock", "T1546"),
            (f"{ccs}\\Services\\WinSock2\\Parameters\\NameSpace_Catalog5\\Catalog_Entries", "winsock_ns", "T1546"),
        ])
        boot = hive.open(f"{ccs}\\Control\\Session Manager")
        if boot:
            for vname in ("BootExecute", "SetupExecute", "Execute", "AppCertDlls"):
                v = boot.value(vname)
                if v:
                    data = v.text(300)
                    sev = "high" if looks_suspicious_path(data) else ("medium" if data else "info")
                    rows.append({"artifact": "session_manager", "key": boot.path,
                                 "value": vname, "data": data, "timestamp": boot.timestamp,
                                 "severity": sev, "technique": "T1546"})
    if htype == "NTUSER":
        checks.extend([
            (r"Software\Microsoft\Windows\CurrentVersion\Policies\System", "user_policies", "T1112"),
            (r"Control Panel\Desktop", "screensaver", "T1546.002"),
            (r"Environment", "environment", "T1574"),
            (r"Software\Microsoft\Command Processor", "cmd_autorun", "T1546"),
            (r"Software\Microsoft\Office\Test\Special\Perf", "office_test", "T1137.002"),
        ])
        desk = hive.open(r"Control Panel\Desktop")
        if desk:
            scr = desk.get_str("SCRNSAVE.EXE")
            active = desk.get_str("ScreenSaveActive")
            if scr:
                sev = "high" if looks_suspicious_path(scr) else "medium"
                rows.append({"artifact": "screensaver", "key": desk.path,
                             "value": "SCRNSAVE.EXE", "data": scr, "active": active,
                             "timestamp": desk.timestamp, "severity": sev,
                             "technique": "T1546.002"})
        cmd = hive.open(r"Software\Microsoft\Command Processor")
        if cmd:
            ar = cmd.get_str("AutoRun")
            if ar:
                rows.append({"artifact": "cmd_autorun", "key": cmd.path, "value": "AutoRun",
                             "data": ar, "timestamp": cmd.timestamp,
                             "severity": "high", "technique": "T1546"})
    for path, art, tech in checks:
        k = hive.open(path)
        if k is None:
            continue
        if art == "appcert":
            v = k.value("AppCertDlls")
            if v:
                rows.append({"artifact": art, "key": k.path, "value": "AppCertDlls",
                             "data": v.text(300), "timestamp": k.timestamp,
                             "severity": "high", "technique": tech})
            continue
        for sk in k.subkeys() or []:
            rows.append({"artifact": art, "key": sk.path, "name": sk.name,
                         "timestamp": sk.timestamp, "severity": "medium",
                         "technique": tech, "values": sk.n_values})
        for v in k.values():
            if v.name:
                rows.append({"artifact": art, "key": k.path, "value": v.display_name,
                             "data": v.text(200), "timestamp": k.timestamp,
                             "severity": "info", "technique": tech})
    return rows

def extract_security_settings(hive: Hive) -> List[Dict[str, Any]]:
    """Defender / firewall / audit polic."""
    rows: List[Dict[str, Any]] = []
    htype = detect_hive_type(hive)
    if htype == "SOFTWARE":
        paths = [
            (r"Microsoft\Windows Defender", "defender"),
            (r"Policies\Microsoft\Windows Defender", "defender_policy"),
            (r"Microsoft\Windows\CurrentVersion\Policies\System", "uac"),
        ]
        for p, art in paths:
            k = hive.open(p)
            if k is None:
                continue
            for v in k.values():
                data = v.text(200)
                sev = "info"
                n = v.name.lower()
                if any(x in n for x in ("disable", "enable", "firewall", "antivirus",
                                         "realtime", "tamper", "consentprompt")):
                    sev = "medium"
                    if any(x in n for x in ("disableantispyware", "disablerealtimemonitoring",
                                             "tamperprotection")) and str(data) not in ("0", "0x00000000 (0)", ""):
                        sev = "high"
                rows.append({"artifact": art, "key": k.path, "value": v.display_name,
                             "data": data, "timestamp": k.timestamp, "severity": sev})
    if htype == "SYSTEM":
        ccs = hive.current_control_set()
        term = hive.open(f"{ccs}\\Control\\Terminal Server")
        if term:
            fdeny = term.get("fDenyTSConnections", None)
            rows.append({"artifact": "rdp_config", "key": term.path,
                         "value": "fDenyTSConnections", "data": str(fdeny),
                         "enabled": fdeny == 0, "timestamp": term.timestamp,
                         "severity": "medium" if fdeny == 0 else "info"})
        fw = hive.open(f"{ccs}\\Services\\SharedAccess\\Parameters\\FirewallPolicy")
        if fw:
            for sk in fw.subkeys():
                en = sk.get("EnableFirewall", sk.get("DoNotAllowExceptions", None))
                rows.append({"artifact": "firewall", "key": sk.path, "name": sk.name,
                             "enable": en, "timestamp": sk.timestamp, "severity": "info"})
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

def list_artifacts() -> List[Tuple[str, str]]:
    return [(k, v[0]) for k, v in ARTIFACT_REGISTRY.items()]

def run_artifact(hive: Hive, name: str) -> List[Dict[str, Any]]:
    key = name.lower().strip()
    if key not in ARTIFACT_REGISTRY:
        raise KeyError(f"unknown artifact '{name}'. Use --list-artifacts.")
    return ARTIFACT_REGISTRY[key][1](hive)

def run_all_artifacts(hive: Hive) -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {}
    for name, (_desc, fn) in ARTIFACT_REGISTRY.items():
        try:
            out[name] = fn(hive)
        except Exception as e:
            hive.anomaly(f"artifact '{name}' failed: {e}")
            out[name] = []
    return out
