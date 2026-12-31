from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .config import CONFIG
from .regtypes import BIG_DATA_SEGMENT, HBIN_HEADER_SIZE, MAX_LIST_DEPTH, MAX_WALK_KEYS, NK_COMP_NAME, NK_HIVE_ENTRY, REGF_BASE_SIZE, REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_EXPAND_SZ, REG_LINK, REG_MULTI_SZ, REG_QWORD, REG_SZ, REG_TYPE_NAMES, VK_COMP_NAME
from .timeutil import filetime_str

class HiveError(Exception):
    """The file is no registry hive, or cannot be read."""

def _u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0] if 0 <= o and o + 2 <= len(b) else 0

def _u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0] if 0 <= o and o + 4 <= len(b) else 0

def _i32(b: bytes, o: int) -> int:
    return struct.unpack_from("<i", b, o)[0] if 0 <= o and o + 4 <= len(b) else 0

def _u64(b: bytes, o: int) -> int:
    return struct.unpack_from("<Q", b, o)[0] if 0 <= o and o + 8 <= len(b) else 0

# a hive holds what programs wrote: shown as codes, or it could steer the terminal
_VISIBLE = {c: f"\\x{c:02x}" for c in [*range(32), *range(127, 160)] if c not in (9, 10, 13)}
_VISIBLE.update({c: f"\\u{c:04x}" for c in [0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A), *range(0xD800, 0xE000)]})

def plain(value: Any) -> Any:
    """Text without control characters, at any depth of a row."""
    if isinstance(value, str):
        return value.translate(_VISIBLE)
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain(v) for v in value]
    return value

def _name(raw: bytes, latin: bool) -> str:
    """Name of a key or value. A NUL inside hides it from Windows' own tools, not from here."""
    return plain(raw.decode("latin-1" if latin else "utf-16-le", errors="replace"))

def decode_utf16(b: bytes) -> str:
    if len(b) % 2:
        b = b[:-1]
    s = b.decode("utf-16-le", errors="replace")
    i = s.find("\x00")
    return s if i < 0 else s[:i]

def regf_checksum(base: bytes) -> int:
    x = 0
    for i in range(0, 508, 4):
        x ^= _u32(base, i)
    if x == 0xFFFFFFFF:
        x = 0xFFFFFFFE
    elif x == 0:
        x = 1
    return x

def lh_hash(name: str) -> int:
    h = 0
    for ch in name.upper():
        h = (h * 37 + ord(ch)) & 0xFFFFFFFF
    return h

class RegValue:
    """A decoded vk record."""
    __slots__ = ("hive", "offset", "name", "vtype", "size", "data_offset",
                 "inline", "flags", "_raw")
    def __init__(self, hive: "Hive", offset: int) -> None:
        self.hive = hive
        self.offset = offset
        self._raw: Optional[bytes] = None
        cell = hive.cell(offset)
        if cell is None or cell[:2] != b"vk":
            raise HiveError(f"bad vk at 0x{offset:x}")
        nlen = _u16(cell, 2)
        raw_size = _u32(cell, 4)
        self.data_offset = _u32(cell, 8)
        self.vtype = _u32(cell, 12)
        self.flags = _u16(cell, 16)
        self.inline = bool(raw_size & 0x80000000)
        self.size = raw_size & 0x7FFFFFFF
        nb = cell[20:20 + nlen]
        self.name = _name(nb, bool(self.flags & VK_COMP_NAME))
    @property
    def type_name(self) -> str:
        return REG_TYPE_NAMES.get(self.vtype, f"0x{self.vtype:x}")
    @property
    def display_name(self) -> str:
        return self.name if self.name else "(Default)"
    def raw(self) -> bytes:
        if self._raw is None:
            self._raw = self.hive.value_data(self)
        return self._raw
    def value(self) -> Any:
        return decode_value(self.vtype, self.raw())
    def text(self, limit: int = 200) -> str:
        return value_to_text(self.vtype, self.raw(), limit)

class RegKey:
    """A decoded nk record."""
    __slots__ = ("hive", "offset", "name", "flags", "last_written", "parent_off",
                 "n_subkeys", "subkeys_off", "n_values", "values_off", "sk_off",
                 "class_off", "class_len", "_path", "_values")
    def __init__(self, hive: "Hive", offset: int, path: str = "") -> None:
        self.hive = hive
        self.offset = offset
        cell = hive.cell(offset)
        if cell is None or cell[:2] != b"nk":
            raise HiveError(f"bad nk at 0x{offset:x}")
        self.flags = _u16(cell, 2)
        self.last_written = _u64(cell, 4)
        self.parent_off = _u32(cell, 16)
        self.n_subkeys = _u32(cell, 20)
        self.subkeys_off = _u32(cell, 28)
        self.n_values = _u32(cell, 36)
        self.values_off = _u32(cell, 40)
        self.sk_off = _u32(cell, 44)
        self.class_off = _u32(cell, 48)
        nlen = _u16(cell, 72)
        self.class_len = _u16(cell, 74)
        nb = cell[76:76 + nlen]
        self.name = _name(nb, bool(self.flags & NK_COMP_NAME))
        self._path = path
        self._values: Optional[List[RegValue]] = None
    @property
    def path(self) -> str:
        return self._path or self.name
    @property
    def timestamp(self) -> str:
        return filetime_str(self.last_written)
    def subkeys(self) -> List["RegKey"]:
        out: List[RegKey] = []
        if self.n_subkeys == 0 or self.subkeys_off in (0, 0xFFFFFFFF):
            return out
        seen = set()
        for off in self.hive.subkey_offsets(self.subkeys_off):
            if off in seen:
                continue
            seen.add(off)
            try:
                child = RegKey(self.hive, off)
            except HiveError as e:
                self.hive.anomaly(str(e))
                continue
            child._path = (self._path + "\\" + child.name) if self._path else child.name
            out.append(child)
        return out
    def subkey(self, name: str) -> Optional["RegKey"]:
        low = name.lower()
        for k in self.subkeys():
            if k.name.lower() == low:
                return k
        return None
    def values(self) -> List[RegValue]:
        if self._values is None:
            self._values = self._read_values()
        return self._values
    def _read_values(self) -> List[RegValue]:
        out: List[RegValue] = []
        if self.n_values == 0 or self.values_off in (0, 0xFFFFFFFF):
            return out
        cell = self.hive.cell(self.values_off)
        if cell is None:
            self.hive.anomaly(f"value list missing for {self.path}")
            return out
        count = min(self.n_values, len(cell) // 4)
        if count < self.n_values:
            self.hive.anomaly(f"value list truncated for {self.path}")
        for i in range(count):
            voff = _u32(cell, i * 4)
            try:
                out.append(RegValue(self.hive, voff))
            except HiveError as e:
                self.hive.anomaly(str(e))
        return out
    def value(self, name: str) -> Optional[RegValue]:
        low = name.lower()
        for v in self.values():
            if v.name.lower() == low:
                return v
        return None
    def get(self, name: str, default: Any = None) -> Any:
        v = self.value(name)
        if v is None:
            return default
        try:
            return v.value()
        except Exception:
            return default
    def get_str(self, name: str, default: str = "") -> str:
        val = self.get(name, None)
        if val is None:
            return default
        if isinstance(val, list):
            return plain("; ".join(str(x) for x in val))
        if isinstance(val, (bytes, bytearray)):
            return val.hex()
        return plain(str(val))
    def class_name(self) -> str:
        if not self.class_len or self.class_off in (0, 0xFFFFFFFF):
            return ""
        cell = self.hive.cell(self.class_off)
        if cell is None:
            return ""
        return plain(decode_utf16(cell[:self.class_len] + b"\x00\x00"))

class Hive:
    """Tolerant random-access reader for the regf format."""
    def __init__(self, data: bytes, source: str = "<memory>") -> None:
        self.data = data
        self.source = source
        self.anomalies: List[str] = []
        self._anom_set: set = set()
        if len(data) < REGF_BASE_SIZE:
            raise HiveError("file too small to be a registry hive (< 4096 bytes)")
        if data[:4] != b"regf":
            raise HiveError("missing 'regf' signature — not a Windows registry hive")
        b = data[:REGF_BASE_SIZE]
        self.seq1 = _u32(b, 4)
        self.seq2 = _u32(b, 8)
        self.last_written = _u64(b, 12)
        self.major = _u32(b, 20)
        self.minor = _u32(b, 24)
        self.file_type = _u32(b, 28)
        self.file_format = _u32(b, 32)
        self.root_offset = _u32(b, 36)
        self.bins_size = _u32(b, 40)
        self.embedded_name = plain(decode_utf16(b[48:48 + 64] + b"\x00\x00"))
        self.checksum = _u32(b, 508)
        self.checksum_calc = regf_checksum(b)
        self.dirty = self.seq1 != self.seq2
        if self.major != 1:
            self.anomaly(f"unexpected major version {self.major}")
        if self.checksum != self.checksum_calc:
            self.anomaly(f"base block checksum mismatch (stored 0x{self.checksum:08x}, "
                         f"calc 0x{self.checksum_calc:08x})")
        if self.dirty:
            self.anomaly("sequence numbers differ — hive is dirty (transaction logs not applied)")
        avail = len(data) - REGF_BASE_SIZE
        if self.bins_size > avail:
            self.anomaly(f"hive bins data truncated ({avail:,} of {self.bins_size:,} bytes present)")
        if data[REGF_BASE_SIZE:REGF_BASE_SIZE + 4] != b"hbin":
            self.anomaly("first hbin signature missing")
        self.bins_end = REGF_BASE_SIZE + min(self.bins_size or avail, avail)
        self._root: Optional[RegKey] = None
    # ── low level ────────────────────────────────────────────
    def anomaly(self, msg: str) -> None:
        if msg not in self._anom_set and len(self.anomalies) < 500:
            self._anom_set.add(msg)
            self.anomalies.append(msg)
    def cell(self, offset: int) -> Optional[bytes]:
        """Payload of the cell at an offset, None if it lies outside the file."""
        if offset in (0, 0xFFFFFFFF):
            return None
        pos = REGF_BASE_SIZE + offset
        if pos + 4 > len(self.data) or offset < 0:
            self.anomaly(f"cell offset 0x{offset:x} beyond end of file")
            return None
        size = _i32(self.data, pos)
        if size == 0:
            self.anomaly(f"zero-size cell at 0x{offset:x}")
            return None
        if size > 0:
            self.anomaly(f"reference to free (unallocated) cell at 0x{offset:x}")
        length = abs(size)
        end = min(pos + length, len(self.data))
        return self.data[pos + 4:end]
    def subkey_offsets(self, list_off: int, depth: int = 0) -> List[int]:
        out: List[int] = []
        if depth > MAX_LIST_DEPTH:
            self.anomaly("subkey index nesting too deep")
            return out
        cell = self.cell(list_off)
        if cell is None or len(cell) < 4:
            return out
        sig = cell[:2]
        cnt = _u16(cell, 2)
        if sig in (b"lf", b"lh"):
            cnt = min(cnt, (len(cell) - 4) // 8)
            for i in range(cnt):
                out.append(_u32(cell, 4 + i * 8))
        elif sig == b"li":
            cnt = min(cnt, (len(cell) - 4) // 4)
            for i in range(cnt):
                out.append(_u32(cell, 4 + i * 4))
        elif sig == b"ri":
            cnt = min(cnt, (len(cell) - 4) // 4)
            for i in range(cnt):
                out.extend(self.subkey_offsets(_u32(cell, 4 + i * 4), depth + 1))
        else:
            self.anomaly(f"unknown subkey list signature {sig!r} at 0x{list_off:x}")
        return out
    def value_data(self, v: RegValue) -> bytes:
        size = v.size
        if size == 0:
            return b""
        if v.inline:
            return struct.pack("<I", v.data_offset)[:min(size, 4)]
        limit = int(CONFIG.get("max_value_bytes", 4 * 1024 * 1024))
        cell = self.cell(v.data_offset)
        if cell is None:
            return b""
        if cell[:2] == b"db" and size > BIG_DATA_SEGMENT and self.minor >= 4:
            nseg = _u16(cell, 2)
            seg_list = self.cell(_u32(cell, 4))
            if seg_list is None:
                self.anomaly(f"big-data segment list missing for value '{v.name}'")
                return b""
            parts: List[bytes] = []
            got = 0
            for i in range(min(nseg, len(seg_list) // 4)):
                seg = self.cell(_u32(seg_list, i * 4))
                if seg is None:
                    self.anomaly(f"big-data segment {i} missing for '{v.name}'")
                    break
                take = min(BIG_DATA_SEGMENT, size - got)
                parts.append(seg[:take])
                got += take
                if got >= size or got >= limit:
                    if got < size:
                        self.anomaly(f"only {got:,} of {size:,} bytes of value '{v.name}' were read (setting max_value_bytes)")
                    break
            return b"".join(parts)[:size]
        if len(cell) < size:
            self.anomaly(f"value '{v.name}' data truncated ({len(cell)} of {size} bytes)")
        return cell[:min(size, limit)]
    # ── high level ───────────────────────────────────────────
    def root(self) -> RegKey:
        if self._root is None:
            try:
                self._root = RegKey(self, self.root_offset, "")
            except HiveError:
                self.anomaly("root key offset invalid — scanning for root nk")
                found = self._scan_root()
                if found is None:
                    raise HiveError("root key not found")
                self._root = found
            self._root._path = ""
        return self._root
    def _scan_root(self) -> Optional[RegKey]:
        pos = REGF_BASE_SIZE
        d = self.data
        while pos + 8 < len(d):
            if d[pos:pos + 4] == b"hbin":
                size = _u32(d, pos + 8) or 4096
                cpos = pos + HBIN_HEADER_SIZE
                end = min(pos + size, len(d))
                while cpos + 6 < end:
                    csz = _i32(d, cpos)
                    if csz == 0:
                        break
                    if csz < 0 and d[cpos + 4:cpos + 6] == b"nk":
                        flags = _u16(d, cpos + 6)
                        if flags & NK_HIVE_ENTRY:
                            try:
                                return RegKey(self, cpos - REGF_BASE_SIZE)
                            except HiveError:
                                pass
                    cpos += abs(csz)
                pos += max(size, 4096)
            else:
                pos += 4096
        return None

    def open(self, path: str) -> Optional[RegKey]:
        """Open a key by its path below the root."""
        path = path.strip().strip("\\").replace("/", "\\")
        k: Optional[RegKey] = self.root()
        if not path:
            return k
        parts = [p for p in path.split("\\") if p]
        if parts and k is not None and parts[0].lower() == k.name.lower() and k.subkey(parts[0]) is None:
            parts = parts[1:]
        for p in parts:
            if k is None:
                return None
            if p.lower() == "currentcontrolset":
                p = self.current_control_set()
            nxt = k.subkey(p)
            if nxt is None:
                return None
            nxt._path = (k._path + "\\" + nxt.name) if k._path else nxt.name
            k = nxt
        return k

    def current_control_set(self) -> str:
        sel = self.root().subkey("Select")
        num = 1
        if sel is not None:
            cur = sel.get("Current", None)
            if isinstance(cur, int) and 0 < cur < 1000:
                num = cur
        return f"ControlSet{num:03d}"

    def walk(self, start: Optional[RegKey] = None, max_depth: int = 64,
             max_keys: int = MAX_WALK_KEYS) -> Iterator[Tuple[RegKey, int]]:
        """Depth-first walk yielding (key, depth)."""
        root = start or self.root()
        stack: List[Tuple[RegKey, int]] = [(root, 0)]
        seen = set()
        count = 0
        while stack:
            k, d = stack.pop()
            if k.offset in seen:
                self.anomaly(f"key loop detected at {k.path}")
                continue
            seen.add(k.offset)
            yield k, d
            count += 1
            if count >= max_keys:
                self.anomaly(f"walk stopped after {max_keys:,} keys")
                return
            if d < max_depth:
                kids = k.subkeys()
                for c in reversed(kids):
                    stack.append((c, d + 1))

    def scan_cells(self) -> Dict[str, Any]:
        """Linear scan of every hbin; counts cells and bytes."""
        d = self.data
        pos = REGF_BASE_SIZE
        counts: Dict[str, int] = {}
        free_bytes = alloc_bytes = bins = 0
        while pos + HBIN_HEADER_SIZE <= min(len(d), self.bins_end):
            if d[pos:pos + 4] != b"hbin":
                self.anomaly(f"hbin signature missing at file offset 0x{pos:x}")
                break
            size = _u32(d, pos + 8)
            if size < 4096 or size % 4096:
                self.anomaly(f"invalid hbin size {size} at 0x{pos:x}")
                break
            bins += 1
            cpos = pos + HBIN_HEADER_SIZE
            end = min(pos + size, len(d))
            while cpos + 4 <= end:
                csz = _i32(d, cpos)
                if csz == 0 or abs(csz) > size:
                    self.anomaly(f"corrupt cell size at 0x{cpos:x}")
                    break
                sig = d[cpos + 4:cpos + 6]
                tag = sig.decode("latin-1") if sig in (b"nk", b"vk", b"sk", b"lf", b"lh",
                                                         b"li", b"ri", b"db") else "data"
                if csz < 0:
                    alloc_bytes += -csz
                    counts[tag] = counts.get(tag, 0) + 1
                else:
                    free_bytes += csz
                cpos += abs(csz)
            pos += size
        return {"hbins": bins, "cells": counts, "allocated": alloc_bytes,
                "free": free_bytes, "deleted_nk_candidates": len(self.recover_deleted_keys())}

    def recover_deleted_keys(self) -> List[Dict[str, str]]:
        """Find nk records inside free cells."""
        out: List[Dict[str, str]] = []
        d = self.data
        pos = REGF_BASE_SIZE
        while pos + HBIN_HEADER_SIZE <= min(len(d), self.bins_end):
            if d[pos:pos + 4] != b"hbin":
                break
            size = _u32(d, pos + 8)
            if size < 4096:
                break
            cpos = pos + HBIN_HEADER_SIZE
            end = min(pos + size, len(d))
            while cpos + 4 <= end:
                csz = _i32(d, cpos)
                if csz == 0 or abs(csz) > size:
                    break
                # freed neighbours are joined, so a record can lie anywhere in the free space
                at = d.find(b"nk", cpos + 4, cpos + csz) if csz > 0 else -1
                while at >= 0:
                    nb = d[at:cpos + csz]
                    nlen = _u16(nb, 72)
                    stamp = filetime_str(_u64(nb, 4))
                    raw = nb[76:76 + nlen]
                    name = _name(raw, bool(_u16(nb, 2) & NK_COMP_NAME))
                    if (at - 4 - cpos) % 8 == 0 and stamp and 0 < nlen == len(raw) and name.isprintable():
                        out.append({"offset": "0x" + format(at - 4 - REGF_BASE_SIZE, "x"),
                                    "name": name, "last_written": stamp, "values": str(_u32(nb, 36))})
                    at = d.find(b"nk", at + 2, cpos + csz)
                cpos += abs(csz)
            pos += size
        return out

# --- VALUE DECODING ---

def decode_value(vtype: int, raw: bytes) -> Any:
    if vtype in (REG_SZ, REG_EXPAND_SZ, REG_LINK):
        if len(raw) % 2 == 0 or (len(raw) >= 2 and raw[1] == 0):
            return decode_utf16(raw)
        return raw.decode("latin-1", errors="replace").rstrip("\x00")
    if vtype == REG_DWORD:
        return _u32(raw + b"\x00" * 4, 0) if raw else 0
    if vtype == REG_DWORD_BIG_ENDIAN:
        return struct.unpack(">I", (raw + b"\x00" * 4)[:4])[0] if raw else 0
    if vtype == REG_QWORD:
        return _u64(raw + b"\x00" * 8, 0) if raw else 0
    if vtype == REG_MULTI_SZ:
        if len(raw) % 2:
            raw = raw[:-1]
        s = raw.decode("utf-16-le", errors="replace")
        return [x for x in s.split("\x00") if x]
    return bytes(raw)

def hexdump(b: bytes, limit: int = 256, indent: str = "      ") -> str:
    lines = []
    for i in range(0, min(len(b), limit), 16):
        chunk = b[i:i + 16]
        hx = " ".join(f"{x:02x}" for x in chunk)
        asc = "".join(chr(x) if 32 <= x < 127 else "." for x in chunk)
        lines.append(f"{indent}{i:08x}  {hx:<47}  {asc}")
    if len(b) > limit:
        lines.append(f"{indent}… {len(b) - limit:,} more bytes")
    return "\n".join(lines)

def value_to_text(vtype: int, raw: bytes, limit: int = 200) -> str:
    try:
        v = decode_value(vtype, raw)
    except Exception:
        v = raw
    if isinstance(v, int):
        txt = f"0x{v:08x} ({v})" if vtype != REG_QWORD else f"0x{v:016x} ({v})"
        if vtype == REG_QWORD and 0x01C0000000000000 < v < 0x0200000000000000:
            ts = filetime_str(v)
            if ts:
                txt += " [" + ts + "]"
        return txt
    if isinstance(v, list):
        txt = " | ".join(v)
    elif isinstance(v, (bytes, bytearray)):
        txt = v[:max(1, limit // 3)].hex(" ")
        if len(v) > limit // 3:
            txt += f" … ({len(v):,} bytes)"
        return txt
    else:
        txt = str(v)
    txt = plain(txt.replace("\r", "\\r").replace("\n", "\\n"))
    return txt if len(txt) <= limit else txt[:limit - 1] + "…"

def load_hive(path: str) -> Hive:
    p = Path(path).expanduser()
    if not p.exists():
        raise HiveError(f"file not found: {p}")
    if p.is_dir():
        raise HiveError(f"is a directory: {p}")
    try:
        with open(p, "rb") as fh:
            if fh.read(4) != b"regf":
                raise HiveError(f"{p}: missing 'regf' signature — not a Windows registry hive")
            fh.seek(0)
            data = fh.read()
    except OSError as e:
        raise HiveError(f"cannot read {p}: {e.strerror}")
    return Hive(data, plain(str(p)))
