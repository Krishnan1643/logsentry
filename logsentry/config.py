"""
config.py

Persistent settings live in ~/.logsentry/config.json so scan
thresholds and whitelisted IPs survive between runs, the same way
a real CLI tool (like git or docker) keeps its own config directory.
"""

import json
import os
from pathlib import Path

CONFIG_DIR = Path.home() / ".logsentry"
CONFIG_FILE = CONFIG_DIR / "config.json"
DB_FILE = CONFIG_DIR / "history.db"

DEFAULTS = {
    "min_failures": 6,
    "window_minutes": 10,
    "whitelist": [],
}


def ensure_config_dir():
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if not CONFIG_FILE.exists():
        save_config(DEFAULTS)


def load_config() -> dict:
    ensure_config_dir()
    try:
        with open(CONFIG_FILE) as f:
            data = json.load(f)
    except (json.JSONDecodeError, FileNotFoundError):
        data = {}
    merged = {**DEFAULTS, **data}
    return merged


def save_config(cfg: dict):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_FILE, "w") as f:
        json.dump(cfg, f, indent=2)


def add_to_whitelist(ip: str):
    cfg = load_config()
    if ip not in cfg["whitelist"]:
        cfg["whitelist"].append(ip)
        save_config(cfg)


def remove_from_whitelist(ip: str):
    cfg = load_config()
    if ip in cfg["whitelist"]:
        cfg["whitelist"].remove(ip)
        save_config(cfg)
