from __future__ import annotations

from .severity import SEVERITIES
import json
from pathlib import Path
from typing import Any, Dict, List

from .ui import err

_APP_DIR      = Path.home() / "ORegHunt"
_CONFIG_FILE  = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "save_dir":        str(_APP_DIR),
    "clipboard":       True,
    "tree_depth":      3,
    "tree_max_keys":   400,
    "timeline_limit":  60,
    "max_value_bytes": 4 * 1024 * 1024,
    "min_severity":    "info",
    "show_guidance":   True,
    "max_rows":        60,
    "last_hive":       "",
}

CONFIG_PROBLEMS: List[str] = []

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            data = json.loads(_CONFIG_FILE.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("an object with settings is expected")
            for k, v in data.items():
                if k not in cfg:
                    CONFIG_PROBLEMS.append(f"unknown setting: {k}")
                elif type(v) is not type(cfg[k]) or type(v) is int and v < 1 or k == "min_severity" and v not in SEVERITIES:
                    CONFIG_PROBLEMS.append(f"{k}: {v!r} cannot be used, {cfg[k]!r} is")
                else:
                    cfg[k] = v
    except (OSError, ValueError) as e:
        CONFIG_PROBLEMS.append(f"{_CONFIG_FILE} not read, defaults are used: {e}")
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
