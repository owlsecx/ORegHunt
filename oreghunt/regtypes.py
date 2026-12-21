from __future__ import annotations

from typing import Dict

REG_NONE                       = 0
REG_SZ                         = 1
REG_EXPAND_SZ                  = 2
REG_BINARY                     = 3
REG_DWORD                      = 4
REG_DWORD_BIG_ENDIAN           = 5
REG_LINK                       = 6
REG_MULTI_SZ                   = 7
REG_RESOURCE_LIST              = 8
REG_FULL_RESOURCE_DESCRIPTOR   = 9
REG_RESOURCE_REQUIREMENTS_LIST = 10
REG_QWORD                      = 11

REG_TYPE_NAMES: Dict[int, str] = {
    0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY",
    4: "REG_DWORD", 5: "REG_DWORD_BIG_ENDIAN", 6: "REG_LINK", 7: "REG_MULTI_SZ",
    8: "REG_RESOURCE_LIST", 9: "REG_FULL_RESOURCE_DESCRIPTOR",
    10: "REG_RESOURCE_REQUIREMENTS_LIST", 11: "REG_QWORD",
}

REGF_BASE_SIZE   = 4096
HBIN_HEADER_SIZE = 32
BIG_DATA_SEGMENT = 16344
NK_COMP_NAME     = 0x0020
NK_HIVE_ENTRY    = 0x0004
NK_HIVE_EXIT     = 0x0002
NK_VOLATILE      = 0x0001
NK_SYMLINK       = 0x0010
VK_COMP_NAME     = 0x0001
MAX_LIST_DEPTH   = 8
MAX_WALK_KEYS    = 2_000_000
