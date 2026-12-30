"""One headless Claude Code call per day, on a Claude subscription (no API key).

`claude -p` runs with tools disabled, no settings/MCP/skills/session
persistence, a clean environment (no intel keys leak into it) and an empty
working directory, and is held to a JSON Schema so the reply is structured.
The bundle goes in on stdin (too large for argv).
"""

import json
import logging
import os
import shutil
import subprocess
import time
from pathlib import Path

from . import schema
from .config import HUNT_ENV, ROOT, STATE_DIR, load_env

log = logging.getLogger("llm")
SYSTEM_PROMPT = ROOT / "prompts" / "system.md"
REPAIR_PROMPT = ROOT / "prompts" / "repair.md"
ROLLUP_PROMPT = ROOT / "prompts" / "rollup.md"
ROWS_PROMPT = ROOT / "prompts" / "rows.md"
REVIEW_PROMPT = ROOT / "prompts" / "review.md"
# What makes a query's logic sound, in one place: appended to the system prompt of every call that
# writes or rewrites a hunt's query (the daily brief, the roll-up, the review), so they cannot drift apart.
LOGIC_RULES = ROOT / "prompts" / "query_logic.md"
# Pinned by full name: the "opus" alias resolves differently per CLI version
# (the old npm copy in /usr/local/bin mapped it to claude-opus-4-7).
MODEL = "claude-opus-5-6"
EFFORT = "high"
TIMEOUT_S = 15 * 60
REPAIR_TIMEOUT_S = 5 * 60      # a repair is a small edit; never worth holding the brief for long
# Test rows for the planted test (huntagent/planted.py), at the project's effort. Measured 2026-12-23 on
# stored lead hunts: 83-124 s a call at high (3 hunts), 47-96 s at low (8); a lower effort is the first
# thing to try if this call starts timing out.
ROWS_EFFORT = EFFORT
ROWS_TIMEOUT_S = 5 * 60        # an enrichment: one attempt, and the brief goes out without it
REVIEW_TIMEOUT_S = 15 * 60     # three hunts read and rewritten where needed (407 s measured): one attempt, originals ship if it fails

LANES = ["Endpoint (MDE)", "Email & Collaboration (MDO)", "Identity (Entra ID / MDI)",
         "Cloud apps (MDA)", "Data (Purview)"]

_STR = {"type": "string"}
_STRS = {"type": "array", "items": _STR}
STARTER_QUERY = {"type": "object", "additionalProperties": False,
                 "required": ["kql", "why_this_query", "logic", "tuning"],
                 "properties": {"kql": _STR, "why_this_query": _STR, "logic": _STRS, "tuning": _STRS}}
_ATTACK = {"type": "array", "items": {
    "type": "object", "additionalProperties": False, "required": ["id", "name"],
    "properties": {"id": _STR, "name": _STR}}}
HYPOTHESIS = {
    "type": "object", "additionalProperties": False,
    "required": ["rank", "title", "lane", "hypothesis", "why_today", "source_ids", "attack", "tables",
                 "look_for", "follow_up", "blind_spots", "starter_query", "iocs", "false_positives", "priority",
                 "confidence", "coverage", "is_follow_up"],
    "properties": {
        "rank": {"type": "integer", "minimum": 1, "maximum": 3},
        "title": _STR,
        "lane": {"type": "string", "enum": LANES},
        "hypothesis": _STR,
        "why_today": _STR,
        "source_ids": _STRS,
        "attack": _ATTACK,
        "tables": _STRS,
        "look_for": _STRS,          # what the starter query checks
        "follow_up": _STRS,         # what the analyst checks by hand: the query does not
        "blind_spots": _STRS,       # what neither can see
        "starter_query": STARTER_QUERY,
        "iocs": {"type": "array", "items": {
            "type": "object", "additionalProperties": False, "required": ["type", "value", "context"],
            "properties": {"type": {"type": "string", "enum": ["domain", "url", "ipv4", "sha256", "sha1", "md5",
                                                               "email", "cve", "other"]},
                           "value": _STR, "context": _STR}}},
        "false_positives": _STRS,
        "priority": {"type": "string", "enum": ["high", "medium", "low"]},
        "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
        "coverage": {"type": "object", "additionalProperties": False, "required": ["status", "note"],
                     "properties": {"status": {"type": "string", "enum": ["covered", "partial", "gap", "n/a"]},
                                    "note": _STR}},
        "is_follow_up": {"type": "boolean"},
    },
}
SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["landscape", "hypotheses", "also_notable"],
    "properties": {
        "landscape": _STR,
        "hypotheses": {"type": "array", "minItems": 3, "maxItems": 3, "items": HYPOTHESIS},
        "also_notable": {"type": "array", "maxItems": 4, "items": {
            "type": "object", "additionalProperties": False, "required": ["text", "source_ids"],
            "properties": {"text": _STR, "source_ids": _STRS}}},
    },
}


# The review call (huntagent/review.py): what a second reader found in each hunt and, where it rewrote
# the hunt, every part of the card that has to agree with the query.
_FINDING = {"type": "object", "additionalProperties": False, "required": ["severity", "problem", "fixed", "note"],
            "properties": {"severity": {"type": "string", "enum": ["high", "medium", "low"]}, "problem": _STR,
                           "fixed": {"type": "boolean"}, "note": _STR}}
REVIEW_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["reviews"],
    "properties": {"reviews": {"type": "array", "items": {
        "type": "object", "additionalProperties": False,
        "required": ["rank", "findings", "revised", "hypothesis", "look_for", "follow_up", "blind_spots",
                     "false_positives", "starter_query"],
        "properties": {"rank": {"type": "integer"}, "findings": {"type": "array", "items": _FINDING},
                       "revised": {"type": "boolean"}, "hypothesis": _STR, "look_for": _STRS, "follow_up": _STRS,
                       "blind_spots": _STRS, "false_positives": _STRS, "starter_query": STARTER_QUERY}}}},
}


REPAIR_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["repairs"],
    "properties": {"repairs": {"type": "array", "items": {
        "type": "object", "additionalProperties": False, "required": ["rank", "starter_query", "change_note"],
        "properties": {"rank": {"type": "integer"}, "starter_query": STARTER_QUERY, "change_note": _STR}}}},
}


# What the analyst types into Defender's custom detection wizard for the nominated detection. The
# frequency keys and tactic names are readiness.FREQUENCIES and readiness.TACTICS (a test holds them equal).
RULE = {"type": "object", "additionalProperties": False,
        "required": ["frequency", "tactic", "techniques", "alert_title", "alert_description", "recommended_actions"],
        "properties": {"frequency": {"type": "string", "enum": ["24h", "12h", "3h", "1h", "continuous"]},
                       "tactic": {"type": "string", "enum": [
                           "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
                           "Privilege Escalation", "Stealth", "Defense Impairment", "Credential Access", "Discovery",
                           "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"]},
                       "techniques": _STRS, "alert_title": _STR, "alert_description": _STR,
                       "recommended_actions": _STRS}}

# The Friday roll-up. No array-length keywords: counts are trimmed in rollup.check instead.
ROLLUP_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["summary", "themes", "nomination", "runners_up"],
    "properties": {
        "summary": _STR,
        "themes": {"type": "array", "items": {
            "type": "object", "additionalProperties": False,
            "required": ["name", "hunt_ids", "attack_ids", "why_recurring", "pack_coverage"],
            "properties": {"name": _STR, "hunt_ids": _STRS, "attack_ids": _STRS, "why_recurring": _STR,
                           "pack_coverage": {"type": "string", "enum": ["covered", "partial", "gap"]}}}},
        "nomination": {
            "type": "object", "additionalProperties": False,
            "required": ["name", "theme", "severity", "rationale", "attack", "tables", "source_hunt_ids",
                         "starter_query", "rule", "false_positives", "blind_spots", "validation_steps"],
            "properties": {"name": _STR, "theme": _STR,
                           "severity": {"type": "string", "enum": ["high", "medium", "low", "informational"]},
                           "rationale": _STR, "attack": _ATTACK, "tables": _STRS, "source_hunt_ids": _STRS,
                           "starter_query": STARTER_QUERY, "rule": RULE, "false_positives": _STRS,
                           "blind_spots": _STRS, "validation_steps": _STRS}},
        "runners_up": {"type": "array", "items": {
            "type": "object", "additionalProperties": False, "required": ["name", "hunt_ids", "reason"],
            "properties": {"name": _STR, "hunt_ids": _STRS, "reason": _STR}}},
    },
}


# Test rows for one hunt: an attack and a benign lookalike. A row may name any column, so
# `values` and `shared` are free-form; planted.expand drops what is not a column and caps the counts.
_VALUES = {"type": "object", "additionalProperties": _STR}
_SCENARIO = {"type": "object", "additionalProperties": False, "required": ["story", "shared", "rows"],
             "properties": {"story": _STR, "shared": _VALUES, "rows": {"type": "array", "items": {
                 "type": "object", "additionalProperties": False, "required": ["table", "minutes_ago", "values"],
                 "properties": {"table": _STR, "minutes_ago": {"type": "integer"}, "repeat": {"type": "integer"},
                                "values": _VALUES}}}}}
ROWS_SCHEMA = {"type": "object", "additionalProperties": False, "required": ["attack", "benign"],
               "properties": {"attack": _SCENARIO, "benign": _SCENARIO}}


class LLMError(RuntimeError):
    pass


def build_prompt(today, since, until, focus_tables, other_tables, hunt_pack, recent, bundle_text, missed_days=0,
                 gaps=(), columns=None, action_types=None):
    lanes = "\n".join(f"- {lane}: {', '.join(t)}" for lane, t in focus_tables.items())
    pack = "\n".join(f"- #{d['id']} {d['name']} ({', '.join(d['techniques'])}; {d['tactic']})" for d in hunt_pack) \
        or "- (none on file)"
    hist = "\n".join(f"- {r['date']}: {r['title']} [{', '.join(r['attack'])}]" for r in recent) \
        or "- (no history yet: this is the first brief)"
    catch_up = ""
    if missed_days:
        catch_up = f"""
This is a catch-up brief. The server was off, {missed_days} weekday brief(s) were missed, and this window covers \
{round((until - since).total_seconds() / 86400)} days instead of one. Choose the three hunts still worth running today: \
prefer activity that is ongoing or recent over something already contained, and when an item is several days old say so \
in `why_today`. Say in `landscape` that this brief covers the outage period.
"""
    if gaps:   # a long window outruns what some sources can return
        catch_up += ("\nSome sources could not cover the whole window, so its oldest days are thinner than the "
                     "rest:\n" + "\n".join(f"- {g}" for g in gaps) + "\n")
    offered = {t for tables in focus_tables.values() for t in tables} | set(other_tables)
    listed = schema.describe(columns, offered)
    table_columns = f"""
<table_columns>
Every column each table has, from Microsoft Learn. A column is a string unless a type follows it in brackets. \
A query can read only these columns from a table, plus the names the query defines itself.
{listed}
</table_columns>
""" if listed else ""
    values = schema.describe_action_types(action_types, offered)
    if values:
        table_columns += f"""
<action_types>
Every value `ActionType` takes in these tables, as the Defender portal documents them. Compare `ActionType` only with \
these values, spelled exactly. A table that has an `ActionType` column and is not listed here has no published list.
{values}
</action_types>
"""
    return f"""Today is {today}. Intel window: {since:%Y-%m-%d %H:%M} UTC to {until:%Y-%m-%d %H:%M} UTC.
{catch_up}
<defender_tables>
Analyst focus lanes and their Advanced Hunting tables:
{lanes}
Other valid tables: {', '.join(sorted(other_tables))}
</defender_tables>
{table_columns}
<existing_detections>
The analyst's current custom detections (Defender XDR, KQL):
{pack}
</existing_detections>

<recent_hypotheses>
Hunts already proposed in recent briefs. Don't repeat them unless today's intel materially changes them:
{hist}
</recent_hypotheses>

<intel_bundle>
{bundle_text}
</intel_bundle>

Produce today's brief: exactly three ranked hunt hypotheses, plus `landscape` and `also_notable`, following the system instructions."""


def claude_path():
    # Prefer the native install (~/.local/bin, current version) over whatever is first
    # on PATH: an old npm copy in /usr/local/bin made manual runs differ from cron.
    native = Path.home() / ".local" / "bin" / "claude"
    return str(native) if native.exists() else (shutil.which("claude") or str(native))


def _clean_env():
    keep = {k: os.environ[k] for k in ("HOME", "USER", "LOGNAME", "LANG", "TZ") if k in os.environ}
    keep.setdefault("HOME", str(Path.home()))
    keep.setdefault("LANG", "C.UTF-8")
    keep["PATH"] = f"{Path.home() / '.local' / 'bin'}:/usr/local/bin:/usr/bin:/bin"
    # Long-lived subscription token from `claude setup-token` (made for headless use;
    # the interactive login in ~/.claude can expire unattended, as on 2026-11-04).
    # Only this one key crosses over; ANTHROPIC_API_KEY etc. stay out.
    token = os.environ.get("CLAUDE_CODE_OAUTH_TOKEN") or load_env(HUNT_ENV).get("CLAUDE_CODE_OAUTH_TOKEN")
    if token:
        keep["CLAUDE_CODE_OAUTH_TOKEN"] = token
    return keep


def _command(system_prompt, schema=SCHEMA, effort=None):
    return [claude_path(), "-p", "--output-format", "json", "--model", MODEL, "--effort", effort or EFFORT,
            "--tools", "", "--setting-sources", "", "--strict-mcp-config", "--disable-slash-commands",
            "--no-session-persistence", "--system-prompt", system_prompt,
            "--json-schema", json.dumps(schema, separators=(",", ":"))]


def parse_structured(stdout):
    """`claude -p --output-format json` -> (the schema-validated object, meta)."""
    try:
        d = json.loads(stdout)
    except json.JSONDecodeError as e:
        raise LLMError(f"CLI output not JSON: {stdout[:300]!r}") from e
    if d.get("is_error") or d.get("subtype") != "success":
        raise LLMError(f"CLI error: subtype={d.get('subtype')} result={str(d.get('result'))[:300]}")
    out = d.get("structured_output")
    if out is None:
        try:
            out = json.loads(d.get("result") or "")
        except json.JSONDecodeError as e:
            raise LLMError("no structured_output and result is not JSON") from e
    if not isinstance(out, dict):
        raise LLMError(f"structured output is not an object: {str(out)[:200]!r}")
    # modelUsage also lists small helper calls (e.g. Haiku), often first: report the
    # model that produced the most output, i.e. the one that wrote the brief.
    usage = d.get("modelUsage") or {}
    main = max(usage, key=lambda m: (usage[m] or {}).get("outputTokens", 0), default=None)
    return out, {"model": main or MODEL, "turns": d.get("num_turns")}


def parse_cli_output(stdout):
    """The daily brief: exactly three hypotheses."""
    out, meta = parse_structured(stdout)
    hyps = out.get("hypotheses")
    if not isinstance(hyps, list) or len(hyps) != 3:
        raise LLMError(f"expected 3 hypotheses, got {len(hyps) if isinstance(hyps, list) else hyps!r}")
    # The schema bounds a rank to 1-3 but cannot make the three differ, and the history,
    # the library and the query repair all tell a day's hunts apart by rank.
    ranks = [h.get("rank") for h in hyps]
    if len(set(ranks)) != 3:
        for i, h in enumerate(sorted(hyps, key=lambda h: h.get("rank") or 9), 1):   # stable: ties keep their order
            h["rank"] = i
        log.warning("hunt ranks %s were not distinct; renumbered", ranks)
    return out, meta


def _run(prompt, system_file, schema, parse, attempts, timeout, effort=None, rules=False):
    """One locked-down `claude -p` call, retried. Returns (result, meta). `rules` appends the
    shared query logic rules (LOGIC_RULES) to the call's own instructions."""
    system = system_file.read_text() + ("\n\n" + LOGIC_RULES.read_text() if rules else "")
    cwd = STATE_DIR / "llm_cwd"          # empty dir: nothing for CLAUDE.md discovery to find
    cwd.mkdir(parents=True, exist_ok=True)
    last = None
    for attempt in range(1, attempts + 1):
        t0 = time.time()
        try:
            proc = subprocess.run(_command(system, schema, effort), input=prompt, capture_output=True, text=True,
                                  timeout=timeout, env=_clean_env(), cwd=cwd)
            if proc.returncode != 0 and not proc.stdout.strip():
                raise LLMError(f"exit {proc.returncode}: {proc.stderr.strip()[:300]}")
            out, meta = parse(proc.stdout)
            meta["seconds"] = round(time.time() - t0, 1)
            meta["attempt"] = attempt
            return out, meta
        except subprocess.TimeoutExpired:
            last = LLMError(f"timed out after {timeout}s")
        except LLMError as e:
            last = e
        log.warning("claude attempt %d/%d failed: %s", attempt, attempts, last)
    raise last


def analyze(prompt, attempts=2, timeout=TIMEOUT_S):
    """Returns (result, meta). Raises LLMError after `attempts` failures."""
    return _run(prompt, SYSTEM_PROMPT, SCHEMA, parse_cli_output, attempts, timeout, rules=True)


def review(prompt, timeout=REVIEW_TIMEOUT_S):
    """The day's hunts read by a second call -> ([{rank, findings, revised, ...}], meta).
    One attempt: the caller ships the hunts as they were if this fails."""
    out, meta = _run(prompt, REVIEW_PROMPT, REVIEW_SCHEMA, parse_structured, 1, timeout, rules=True)
    if not isinstance(out.get("reviews"), list):
        raise LLMError("review output has no `reviews` list")
    return out["reviews"], meta


def repair(prompt, timeout=REPAIR_TIMEOUT_S):
    """Flagged starter queries -> ([{rank, starter_query, change_note}], meta).
    One attempt: the caller ships the original query if this fails."""
    out, meta = _run(prompt, REPAIR_PROMPT, REPAIR_SCHEMA, parse_structured, 1, timeout)
    if not isinstance(out.get("repairs"), list):
        raise LLMError("repair output has no `repairs` list")
    return out["repairs"], meta


def rollup(prompt, attempts=2, timeout=TIMEOUT_S):
    """The Friday roll-up -> ({summary, themes, nomination, runners_up}, meta)."""
    out, meta = _run(prompt, ROLLUP_PROMPT, ROLLUP_SCHEMA, parse_structured, attempts, timeout, rules=True)
    if not isinstance(out.get("nomination"), dict):
        raise LLMError("roll-up output has no `nomination`")
    return out, meta


def write_rows(prompt, timeout=ROWS_TIMEOUT_S):
    """Test rows for one hunt -> ({attack, benign}, meta). One attempt: the
    caller reports the query as not tested if this fails."""
    out, meta = _run(prompt, ROWS_PROMPT, ROWS_SCHEMA, parse_structured, 1, timeout, effort=ROWS_EFFORT)
    if not isinstance(out.get("attack"), dict):
        raise LLMError("row writer output has no `attack` scenario")
    return out, meta

