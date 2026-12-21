from __future__ import annotations

import os
import sys
import time
import traceback

from .colours import C, clear, color, no_color, pause, terminal_width
from .identity import __website__
from .interactive import _LAST, module_about, module_artifact, module_audit, module_demo, module_export, module_info, module_key, module_list_artifacts, module_list_rules, module_open, module_settings, module_timeline, module_tree
from .regf_parser import HiveError
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Open Hive",           "load SYSTEM / SOFTWARE / SAM / NTUSER …"),
    ("2",  C.GREEN,   "Hive Info",           "header, checksum, cell scan"),
    ("3",  C.CYAN,    "Key Tree",            "walk subkeys from a starting path"),
    ("4",  C.CYAN,    "Dump Key",            "values + subkeys for one path"),
    ("5",  C.CYAN,    "Extract Artifact",    "autoruns, USB, SAM, ShimCache, …"),
    ("6",  C.MAGENTA, "Full Audit",          "all artifacts + MITRE-mapped rules"),
    ("7",  C.MAGENTA, "Timeline",            "key last-write FILETIME → UTC"),
    ("8",  C.BLUE,    "Export Report",       "TXT / MD / JSON / CSV / SARIF"),
    ("9",  C.BLUE,    "List Artifacts",      "extractor catalogue"),
    ("10", C.BLUE,    "List Rules",          "audit ruleset catalogue"),
    ("D",  C.YELLOW,  "Self-Test Demo",      "synthetic hive round-trip"),
    ("S",  C.YELLOW,  "Settings",            "save dir, severity floor, …"),
    ("A",  C.YELLOW,  "About",               "version & scope"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_open,
    "2":  module_info,
    "3":  module_tree,
    "4":  module_key,
    "5":  module_artifact,
    "6":  module_audit,
    "7":  module_timeline,
    "8":  module_export,
    "9":  module_list_artifacts,
    "10": module_list_rules,
    "D":  module_demo,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        loaded = _LAST.get("path") or "(none)"
        print(color(f"  Loaded hive: {loaded}", C.DIM))
        print()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(); return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except HiveError as e:
                err(str(e))
            except Exception as e:
                err(f"{type(e).__name__}: {e}")
                if os.environ.get("OREGHUNT_DEBUG"):
                    traceback.print_exc()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
