from __future__ import annotations

import os
import struct
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

from .regf_parser import HiveError, _u32, regf_checksum
from .regtypes import HBIN_HEADER_SIZE, NK_COMP_NAME, NK_HIVE_ENTRY, REGF_BASE_SIZE, REG_DWORD, REG_EXPAND_SZ, REG_SZ, VK_COMP_NAME
from .timeutil import dt_to_filetime

def _align(n: int, a: int = 8) -> int:
    return (n + (a - 1)) & ~(a - 1)

class HiveBuilder:
    """Minimal regf writer for the self-test."""

    def __init__(self) -> None:
        self.cells: List[bytes] = []
        self.size = HBIN_HEADER_SIZE

    def add(self, payload: bytes) -> int:
        """Append an allocated cell; return its offset."""
        off = self.size
        total = _align(4 + len(payload), 8)
        cell = struct.pack("<i", -(total)) + payload + b"\x00" * (total - 4 - len(payload))
        self.cells.append(cell)
        self.size += total
        return off

    def _nk(self, name: str, flags: int = NK_COMP_NAME, parent: int = 0,
            subkeys_off: int = 0xFFFFFFFF, n_subkeys: int = 0,
            values_off: int = 0xFFFFFFFF, n_values: int = 0,
            last_written: Optional[int] = None) -> int:
        nb = name.encode("latin-1")
        lw = last_written if last_written is not None else dt_to_filetime(datetime.now(timezone.utc))
        body = bytearray(76 + len(nb))
        body[0:2] = b"nk"
        struct.pack_into("<H", body, 2, flags)
        struct.pack_into("<Q", body, 4, lw)
        struct.pack_into("<I", body, 16, parent)
        struct.pack_into("<I", body, 20, n_subkeys)
        struct.pack_into("<I", body, 24, 0)
        struct.pack_into("<I", body, 28, subkeys_off)
        struct.pack_into("<I", body, 32, 0xFFFFFFFF)
        struct.pack_into("<I", body, 36, n_values)
        struct.pack_into("<I", body, 40, values_off)
        struct.pack_into("<I", body, 44, 0xFFFFFFFF)
        struct.pack_into("<I", body, 48, 0xFFFFFFFF)
        struct.pack_into("<H", body, 72, len(nb))
        struct.pack_into("<H", body, 74, 0)
        body[76:76 + len(nb)] = nb
        return self.add(bytes(body))

    def _vk(self, name: str, vtype: int, data: bytes, inline: bool = False) -> int:
        nb = name.encode("latin-1")
        if inline and len(data) <= 4:
            dval = _u32(data + b"\x00" * 4, 0)
            size = 0x80000000 | len(data)
            doff = dval
            payload_data = b""
        else:
            doff = self.add(data)
            size = len(data)
            payload_data = b""
        body = bytearray(20 + len(nb))
        body[0:2] = b"vk"
        struct.pack_into("<H", body, 2, len(nb))
        struct.pack_into("<I", body, 4, size)
        struct.pack_into("<I", body, 8, doff)
        struct.pack_into("<I", body, 12, vtype)
        struct.pack_into("<H", body, 16, VK_COMP_NAME)
        struct.pack_into("<H", body, 18, 0)
        body[20:20 + len(nb)] = nb
        return self.add(bytes(body) + payload_data)

    def _lf(self, kids: List[Tuple[int, str]]) -> int:
        # kids: list of (nk_offset, name)
        body = bytearray(4 + 8 * len(kids))
        body[0:2] = b"lf"
        struct.pack_into("<H", body, 2, len(kids))
        for i, (off, name) in enumerate(kids):
            struct.pack_into("<I", body, 4 + i * 8, off)
            hint = (name.upper() + "    ")[:4].encode("latin-1")
            body[8 + i * 8:12 + i * 8] = hint
        return self.add(bytes(body))

    def _vlist(self, offs: List[int]) -> int:
        body = b"".join(struct.pack("<I", o) for o in offs)
        return self.add(body)

    def build(self, root_name: str = "ROOT") -> bytes:
        # Build bottom-up: leaves first, then parents.
        # Structure:
        #   ROOT
        #     Microsoft
        #       Windows
        #         CurrentVersion
        #           Run  (EvilPersist = C:\Users\Public\evil.exe)
        #           Uninstall
        #     ControlSet001
        #       Services
        #       Enum
        #         USBSTOR
        #           Disk&Ven_Demo&Prod_Stick&Rev_1.0
        #             1234567890ABC&0  (FriendlyName, Mfg)
        #       Control
        #         ComputerName
        #           ComputerName (ComputerName=OREGHUNT-DEMO)
        #         TimeZoneInformation (StandardName)
        #     Select (Current=1)
        #

        # --- leaf values ---
        # Run key values
        evil = "C:\\Users\\Public\\evil.exe".encode("utf-16-le") + b"\x00\x00"
        vk_run = self._vk("EvilPersist", REG_SZ, evil)

        # Uninstall DemoApp values
        dn = "ORegHunt Demo App".encode("utf-16-le") + b"\x00\x00"
        dv = "1.0.0".encode("utf-16-le") + b"\x00\x00"
        pub = "OWL Security".encode("utf-16-le") + b"\x00\x00"
        vk_dn = self._vk("DisplayName", REG_SZ, dn)
        vk_dv = self._vk("DisplayVersion", REG_SZ, dv)
        vk_pub = self._vk("Publisher", REG_SZ, pub)

        # Service values
        img = "C:\\Windows\\Temp\\demosvc.exe".encode("utf-16-le") + b"\x00\x00"
        vk_img = self._vk("ImagePath", REG_EXPAND_SZ, img)
        vk_start = self._vk("Start", REG_DWORD, struct.pack("<I", 2), inline=True)
        vk_type = self._vk("Type", REG_DWORD, struct.pack("<I", 0x10), inline=True)
        dname = "ORegHunt Demo Service".encode("utf-16-le") + b"\x00\x00"
        vk_dname = self._vk("DisplayName", REG_SZ, dname)

        # USB values
        friendly = "Demo USB Stick".encode("utf-16-le") + b"\x00\x00"
        mfg = "DemoCorp".encode("utf-16-le") + b"\x00\x00"
        vk_friendly = self._vk("FriendlyName", REG_SZ, friendly)
        vk_mfg = self._vk("Mfg", REG_SZ, mfg)

        # ComputerName
        cname = "OREGHUNT-DEMO".encode("utf-16-le") + b"\x00\x00"
        vk_cn = self._vk("ComputerName", REG_SZ, cname)

        # TimeZone
        tz = "Demo Standard Time".encode("utf-16-le") + b"\x00\x00"
        vk_tz = self._vk("StandardName", REG_SZ, tz)
        vk_bias = self._vk("Bias", REG_DWORD, struct.pack("<I", 0), inline=True)

        # Select Current
        vk_cur = self._vk("Current", REG_DWORD, struct.pack("<I", 1), inline=True)

        # value lists
        vl_run = self._vlist([vk_run])
        vl_uninst = self._vlist([vk_dn, vk_dv, vk_pub])
        vl_svc = self._vlist([vk_img, vk_start, vk_type, vk_dname])
        vl_usb = self._vlist([vk_friendly, vk_mfg])
        vl_cn = self._vlist([vk_cn])
        vl_tz = self._vlist([vk_tz, vk_bias])
        vl_sel = self._vlist([vk_cur])

        now = dt_to_filetime(datetime(2026, 10, 14, 12, 0, 0, tzinfo=timezone.utc))

        # leaf keys
        nk_run = self._nk("Run", NK_COMP_NAME, 0, 0xFFFFFFFF, 0, vl_run, 1, now)
        nk_demoapp = self._nk("DemoApp", NK_COMP_NAME, 0, 0xFFFFFFFF, 0, vl_uninst, 3, now)
        lf_uninst = self._lf([(nk_demoapp, "DemoApp")])
        nk_uninst = self._nk("Uninstall", NK_COMP_NAME, 0, lf_uninst, 1, 0xFFFFFFFF, 0, now)

        lf_cv = self._lf([(nk_run, "Run"), (nk_uninst, "Uninstall")])
        nk_cv = self._nk("CurrentVersion", NK_COMP_NAME, 0, lf_cv, 2, 0xFFFFFFFF, 0, now)
        lf_win = self._lf([(nk_cv, "CurrentVersion")])
        nk_win = self._nk("Windows", NK_COMP_NAME, 0, lf_win, 1, 0xFFFFFFFF, 0, now)
        lf_ms = self._lf([(nk_win, "Windows")])
        nk_ms = self._nk("Microsoft", NK_COMP_NAME, 0, lf_ms, 1, 0xFFFFFFFF, 0, now)

        nk_svc = self._nk("DemoSvc", NK_COMP_NAME, 0, 0xFFFFFFFF, 0, vl_svc, 4, now)
        lf_svcs = self._lf([(nk_svc, "DemoSvc")])
        nk_svcs = self._nk("Services", NK_COMP_NAME, 0, lf_svcs, 1, 0xFFFFFFFF, 0, now)

        nk_usb_inst = self._nk("1234567890ABC&0", NK_COMP_NAME, 0, 0xFFFFFFFF, 0, vl_usb, 2, now)
        lf_usb_dev = self._lf([(nk_usb_inst, "1234567890ABC&0")])
        nk_usb_dev = self._nk("Disk&Ven_Demo&Prod_Stick&Rev_1.0", NK_COMP_NAME, 0,
                              lf_usb_dev, 1, 0xFFFFFFFF, 0, now)
        lf_usbstor = self._lf([(nk_usb_dev, "Disk&Ven_Demo&Prod_Stick&Rev_1.0")])
        nk_usbstor = self._nk("USBSTOR", NK_COMP_NAME, 0, lf_usbstor, 1, 0xFFFFFFFF, 0, now)
        lf_enum = self._lf([(nk_usbstor, "USBSTOR")])
        nk_enum = self._nk("Enum", NK_COMP_NAME, 0, lf_enum, 1, 0xFFFFFFFF, 0, now)

        nk_cn = self._nk("ComputerName", NK_COMP_NAME, 0, 0xFFFFFFFF, 0, vl_cn, 1, now)
        lf_cn = self._lf([(nk_cn, "ComputerName")])
        nk_cn_parent = self._nk("ComputerName", NK_COMP_NAME, 0, lf_cn, 1, 0xFFFFFFFF, 0, now)
        nk_tz = self._nk("TimeZoneInformation", NK_COMP_NAME, 0, 0xFFFFFFFF, 0, vl_tz, 2, now)
        lf_ctrl = self._lf([(nk_cn_parent, "ComputerName"), (nk_tz, "TimeZoneInformation")])
        nk_ctrl = self._nk("Control", NK_COMP_NAME, 0, lf_ctrl, 2, 0xFFFFFFFF, 0, now)

        lf_ccs = self._lf([(nk_svcs, "Services"), (nk_enum, "Enum"), (nk_ctrl, "Control")])
        nk_ccs = self._nk("ControlSet001", NK_COMP_NAME, 0, lf_ccs, 3, 0xFFFFFFFF, 0, now)

        nk_sel = self._nk("Select", NK_COMP_NAME, 0, 0xFFFFFFFF, 0, vl_sel, 1, now)

        lf_root = self._lf([(nk_ms, "Microsoft"), (nk_ccs, "ControlSet001"), (nk_sel, "Select")])
        nk_root = self._nk(root_name, NK_COMP_NAME | NK_HIVE_ENTRY, 0, lf_root, 3,
                           0xFFFFFFFF, 0, now)

        bin_payload = b"".join(self.cells)
        if len(bin_payload) != self.size - HBIN_HEADER_SIZE:
            raise HiveError("internal: hive builder size mismatch")
        hbin_size = _align(self.size, 4096)
        hbin = bytearray(hbin_size)
        hbin[0:4] = b"hbin"
        struct.pack_into("<I", hbin, 4, 0)  # relative offset of this bin
        struct.pack_into("<I", hbin, 8, hbin_size)
        struct.pack_into("<Q", hbin, 20, now)
        hbin[HBIN_HEADER_SIZE:HBIN_HEADER_SIZE + len(bin_payload)] = bin_payload
        rem = hbin_size - self.size
        if rem >= 8:
            struct.pack_into("<i", hbin, self.size, rem)

        # Base block
        base = bytearray(REGF_BASE_SIZE)
        base[0:4] = b"regf"
        struct.pack_into("<I", base, 4, 1)   # seq1
        struct.pack_into("<I", base, 8, 1)   # seq2
        struct.pack_into("<Q", base, 12, now)
        struct.pack_into("<I", base, 20, 1)  # major
        struct.pack_into("<I", base, 24, 5)  # minor (XP+)
        struct.pack_into("<I", base, 28, 0)  # file type primary
        struct.pack_into("<I", base, 32, 1)  # format
        struct.pack_into("<I", base, 36, nk_root)
        struct.pack_into("<I", base, 40, hbin_size)
        name = "OREGHUNT-DEMO".encode("utf-16-le")
        base[48:48 + len(name)] = name
        # checksum
        struct.pack_into("<I", base, 508, regf_checksum(bytes(base)))
        return bytes(base) + bytes(hbin)

def make_demo_hive(path: Optional[Path] = None) -> Path:
    data = HiveBuilder().build()
    if path is None:
        fd, name = tempfile.mkstemp(prefix="oreghunt-demo-", suffix=".hiv")
        os.close(fd)
        path = Path(name)
    path.write_bytes(data)
    return path
