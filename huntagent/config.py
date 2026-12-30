"""Paths, secrets, and static reference data.

Secrets and the recipient live in one file, chmod 600 and outside the repo:
  ~/.hunt-agent.env  — threat-intel keys (OTX_API_KEY, ABUSECH_AUTH_KEY, ...),
                       GMAIL_APP_PASSWORD / GMAIL_FROM, and HUNT_RECIPIENT
"""

import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATE_DIR = ROOT / "state"
DB_PATH = STATE_DIR / "hunt.db"
LOG_FILE = STATE_DIR / "agent.log"
LAST_EMAIL = STATE_DIR / "last_email.html"
LAST_BUNDLE = STATE_DIR / "last_bundle.txt"
LAST_ROLLUP = STATE_DIR / "last_rollup.html"
LIBRARY_DIR = ROOT / "library"          # derived from hunt.db; rebuilt by every daily run
KITS_DIR = ROOT / "kits"                # one folder per emailed nomination (huntagent/kit.py); never rewritten
LAST_KIT = STATE_DIR / "last_kit"       # a preview's kit, replaced by each --no-email roll-up
HUNT_ENV = Path.home() / ".hunt-agent.env"
MAIL_ENV = HUNT_ENV                     # GMAIL_APP_PASSWORD / GMAIL_FROM
HUNT_PACK = ROOT.parent / "Threat-Detection-Hunt-Pack"
USER_AGENT = "hunt-agent/1.0 (+personal threat-hunting digest)"


def load_env(path):
    """Parse KEY=VALUE lines. Tolerates comments,
    blank lines, `export ` prefix, CRLF, matched or stray quotes."""
    env = {}
    path = Path(path)
    if not path.exists():
        return env
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        k, _, v = line.partition("=")
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("\"", "'"):
            v = v[1:-1]
        else:
            v = v.strip("\"").strip("'")
        env[k.strip()] = v
    return env


# Who gets the brief, and whose replies to the roll-up count. The environment wins over the
# file. Empty when neither sets it: huntagent/mailer.py then refuses to send or to open a mailbox.
RECIPIENT = (os.environ.get("HUNT_RECIPIENT") or load_env(HUNT_ENV).get("HUNT_RECIPIENT", "")).strip()


def load_feeds():
    return json.loads((ROOT / "config" / "feeds.json").read_text())["rss"]


def load_tables():
    """Returns (focus: {lane: [table]}, all_tables: set)."""
    data = json.loads((ROOT / "config" / "defender_tables.json").read_text())
    focus = data["focus"]
    all_tables = {t for tables in focus.values() for t in tables} | set(data["other"])
    return focus, all_tables


_PACK_ROW = re.compile(r"^\|\s*(\d+)\s*\|\s*\[([^\]]+)\]\([^)]*\)\s*\|\s*([^|]+)\|\s*([^|]+)\|")


def load_hunt_pack(path=None):
    """The analyst's existing detections, parsed from the Hunt Pack README table so the
    list never drifts from the repo. Missing repo -> empty list (not fatal)."""
    readme = Path(path or HUNT_PACK) / "README.md"
    if not readme.exists():
        return []
    out = []
    for line in readme.read_text().splitlines():
        m = _PACK_ROW.match(line.strip())
        if m:
            out.append({
                "id": m.group(1),
                "name": m.group(2).strip(),
                "techniques": [t.strip() for t in m.group(3).split(",") if t.strip()],
                "tactic": m.group(4).strip(),
            })
    return out


def load_columns():
    """{table: {column: type}} from config/defender_columns.json
    (tools/refresh_schema.py). Missing file -> {}: the prompt lists no columns and
    the query check falls back to the text lint without its column check."""
    path = ROOT / "config" / "defender_columns.json"
    return json.loads(path.read_text())["tables"] if path.exists() else {}


def load_action_types():
    """{table: [documented ActionType values]} from config/action_types.json
    (tools/refresh_action_types.py). Only tables with a published list appear.
    Missing file -> {}: the prompts list none and no value is ever questioned."""
    path = ROOT / "config" / "action_types.json"
    return json.loads(path.read_text())["tables"] if path.exists() else {}
