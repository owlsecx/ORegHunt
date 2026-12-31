from __future__ import annotations

import os
import sys

from .cli import cli_main
from .colours import C, color
from .config import CONFIG_PROBLEMS
from .interrupt import single_interrupt
from .menu import main_menu

def main() -> None:
    single_interrupt()
    try:
        if len(sys.argv) > 1:
            sys.exit(cli_main())
        for problem in CONFIG_PROBLEMS:
            print(f"[!] {problem}", file=sys.stderr)
        main_menu()
    except EOFError:
        print()
    except KeyboardInterrupt:
        print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW), file=sys.stderr)
        sys.exit(130)
    except BrokenPipeError:                     # "ORegHunt --hive FILE | head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)
