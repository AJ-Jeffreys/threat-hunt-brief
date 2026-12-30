"""Stage 3 of the query test bench: does the query find a planted instance of what it hunts?

Running a query on empty tables shows that it executes. It cannot show that the
query would return anything when the behavior is really there: a join that
never lines up or a window that excludes its own events runs cleanly and
returns nothing, forever. So for each of the day's hunts and for the Friday
nomination, a second Claude call writes two small sets of rows: the attack as
Defender would record it, and ordinary activity that resembles it. Each set is
loaded into a scratch database on the local engine (huntagent/kusto.py) and the
query is run there.

What the row writer is shown: the hunt as the card states it (title,
hypothesis, ATT&CK, what to look for, indicators, false positives), the columns
of the tables involved, their documented ActionType values, and the query's
settings: the `let` statements that hold plain values, such as its lookback,
thresholds, allowlists and the names it uses for this environment. Without the
settings a correct query fails for no reason (rows on owa.example.com against
a query set to owa.contoso.com). It is never shown the pipeline, nor the
card's account of how the query works.

What a result means:
  matched       found the attack, returned nothing for the lookalike
  matched_both  found the attack and the lookalike. Usual for a broad hunt:
                the benign story is an example of the noise to expect.
  missed        did not find the attack. The query or the rows are off; a
                person should read it. It is not auto-repaired: rewriting a
                query until it matches model-written rows would only loosen it.

The rows come from the model that wrote the query, so the two can share a
blind spot, and a match is evidence the logic hangs together, not that it
fires on real telemetry. The ActionType check (huntagent/literals.py) covers
the blind spot that matters most. Like VirusTotal, this is an enrichment:
whatever goes wrong here, the brief goes out without it.
"""

import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from . import grounding, kusto, llm, schema

log = logging.getLogger("planted")
MAX_SETTINGS = 20
MAX_SETTING_CHARS = 800
MAX_REPEAT = 60          # copies of one written row
MAX_ROWS = 600           # rows in one scenario, after repeats
MAX_AGE_MIN = 400 * 24 * 60
LATE_S = 30 * 60         # a daily run this far in has had its retries: leave the time to the brief

_LET = re.compile(r"^[ \t]*let[ \t]+\w+[ \t]*=[ \t]*(?:dynamic[ \t]*\((?:[^;]|\n)*?\)|[^;|\n]*?)[ \t]*;[^\n]*$", re.M)
_NAME = re.compile(r"[A-Za-z_]\w*")


def _tables_in(code, columns):
    return [t for t in columns if re.search(rf"\b{t}\b", code)]


def settings(kql, columns):
    """The query's `let` statements that hold a plain value, each with the
    comment that follows it. A let that holds a query, a function or another
    name is logic, not a setting."""
    out = []
    for m in _LET.finditer(kql or ""):
        text = m.group(0).strip()
        value = grounding._strip_strings_and_comments(text.split("=", 1)[1])[0].split(";")[0].strip()
        if "{" in value or _tables_in(value, columns):
            continue
        if _NAME.fullmatch(value) and value not in ("true", "false"):
            continue
        out.append(text if len(text) <= MAX_SETTING_CHARS else text[:MAX_SETTING_CHARS - 1] + "…")
    return out[:MAX_SETTINGS]


def build_prompt(hunt, columns, action_types):
    """What the row writer reads. No part of the query but its settings."""
    kql = (hunt.get("starter_query") or {}).get("kql") or ""
    reads = _tables_in(grounding._strip_strings_and_comments(kql)[0], columns)
    tables = sorted({t for t in hunt.get("tables") or [] if t in columns} | set(reads))
    attack = ", ".join(f"{a.get('id')} {a.get('name', '')}".strip() for a in hunt.get("attack") or [])
    parts = [f"<hunt>\nTitle: {hunt.get('title')}\nHypothesis: {hunt.get('hypothesis')}", f"ATT&CK: {attack or '-'}"]
    for label, key in (("What the hunt looks for", "look_for"), ("Likely false positives", "false_positives")):
        if hunt.get(key):
            parts.append(f"{label}:\n" + "\n".join(f"- {x}" for x in hunt[key]))
    if hunt.get("iocs"):
        parts.append("Indicators named by the hunt:\n" + "\n".join(
            f"- {i.get('type')}: {i.get('value')} ({i.get('context', '')})" for i in hunt["iocs"]))
    parts.append("</hunt>")
    parts.append("<query_settings>\n" + ("\n".join(settings(kql, columns)) or "(none)") + "\n</query_settings>")
    parts.append("<table_columns>\n" + schema.describe(columns, tables) + "\n</table_columns>")
    parts.append("<action_types>\n" + (schema.describe_action_types(action_types, tables)
                                       or "(none of these tables has a published list)") + "\n</action_types>")
    return "\n\n".join(parts)


def _int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def expand(scenario, columns, now):
    """What the writer returned for one scenario -> ({table: [row]}, notes).
    Shared values and the timestamp are filled in, repeats are written out, and
    anything that is not a column of its table is dropped and noted."""
    rows, notes, total = {}, set(), 0
    scenario = scenario if isinstance(scenario, dict) else {}
    shared = scenario.get("shared") if isinstance(scenario.get("shared"), dict) else {}
    now = now.replace(microsecond=0)
    for written in scenario.get("rows") or []:
        if not isinstance(written, dict) or not isinstance(written.get("table"), str):
            continue
        table = written["table"]
        if table not in columns:
            notes.add(f"no table {table}")
            continue
        cols = columns[table]
        values = written.get("values") if isinstance(written.get("values"), dict) else {}
        for c in values:
            if c not in cols:
                notes.add(f"{table} has no column {c}")
        base = {c: v for c, v in {**shared, **values}.items() if c in cols and c != "Timestamp" and v is not None}
        age = min(max(_int(written.get("minutes_ago")), 0), MAX_AGE_MIN)
        for i in range(min(max(_int(written.get("repeat"), 1), 1), MAX_REPEAT)):
            if total >= MAX_ROWS:
                notes.add(f"{MAX_ROWS} rows kept, the rest dropped")
                break
            row = {}
            for c, v in base.items():
                v = (v if isinstance(v, str) else json.dumps(v) if isinstance(v, (dict, list)) else str(v))
                v = v.replace("{n}", str(i + 1))
                if cols[c] == "dynamic":
                    try:
                        v = json.loads(v)
                    except ValueError:
                        pass
                row[c] = v
            if "Timestamp" in cols:
                row["Timestamp"] = (now - timedelta(minutes=age + i)).strftime("%Y-%m-%dT%H:%M:%SZ")
            rows.setdefault(table, []).append(row)
            total += 1
    return rows, sorted(notes)


# A story is read by a person, in an email. The writer is told to keep indicators out of
# it; whatever gets through must not be clickable or pass for intel.
_HOSTLIKE = re.compile(r"(?<![\w.@/\\-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}(?![\w-])")
_FILE_ENDINGS = frozenset("""exe dll sys ps1 psm1 psd1 bat cmd vbs vbe js jse wsf wsh hta msi msp lnk scr cpl ocx zip rar 7z iso
img vhd vhdx cab tmp dat log txt ini cfg conf config json xml yaml yml csv db sqlite pdf doc docx docm xls xlsx xlsm ppt pptx
rtf one html htm aspx ashx asmx asp php jsp pyc jar class war so elf bin apk ipa dmg pkg plist bpl node ts mjs cjs lua toml
lock pem crt key pfx kql sql evtx etl reg pol job xsl sct appx msix xpi crx""".split())


def _story(text, haystack):
    text = grounding._scrub(" ".join(str(text or "").split()), haystack, [])
    return _HOSTLIKE.sub(lambda m: m.group(0) if m.group(0).rsplit(".", 1)[1] in _FILE_ENDINGS
                         else m.group(0).replace(".", "[.]"), text)


def _n(count, noun):
    return f"{count} {noun}{'' if count == 1 else 's'}"


def summary(result):
    """One clause saying what the test showed, e.g. for a log line or a file header."""
    attack, benign = (result or {}).get("attack"), (result or {}).get("benign")
    if not attack:
        return ""
    counts = f"({_n(attack['matched'], 'result row')} from {_n(attack['rows'], 'planted row')})"
    if not attack["matched"]:
        return (f"did not match the planted attack {counts}"
                + (f" but did match the benign lookalike ({_n(benign['matched'], 'result row')})"
                   if benign and benign["matched"] else ""))
    if not benign:
        return f"matched the planted attack {counts}"
    if benign["matched"]:
        return f"matched the planted attack {counts} and also the benign lookalike ({_n(benign['matched'], 'result row')})"
    return f"matched the planted attack {counts} and returned nothing for the benign lookalike"


def eligible(hunt):
    """Only a query the engine ran without error is worth writing rows for."""
    sq = hunt.get("starter_query") or {}
    return bool((sq.get("kql") or "").strip()) and grounding.ran(sq)


def test(hunt, columns, action_types, haystack="", now=None, write=None, run_on=None):
    """Write rows for the hunt, plant them, run its query -> (result | None, note).
    `result` is what is stored with the query; None means nothing could be
    concluded, and `note` says why."""
    kql = (hunt.get("starter_query") or {}).get("kql") or ""
    if not kql.strip():
        return None, "not tested: no query"
    try:
        written, meta = (write or llm.write_rows)(build_prompt(hunt, columns, action_types))
    except llm.LLMError as ex:
        return None, f"not tested: the row writer failed ({ex})"
    now = now or datetime.now(timezone.utc)
    sides = {}
    for side in ("attack", "benign"):
        scenario = written.get(side) if isinstance(written.get(side), dict) else {}
        rows, notes = expand(scenario, columns, now)
        count = sum(len(batch) for batch in rows.values())
        if not count:
            if side == "attack":
                return None, ("not tested: the writer returned no usable attack rows"
                              + (f" ({'; '.join(notes)})" if notes else ""))
            sides[side] = None
            continue
        for n in notes:
            log.info("planted rows, %s: %s", side, n)
        ran = (run_on or kusto.run_on)(kql, rows)
        if ran is None:
            return None, "not tested: no engine to run it on"
        if ran.get("error"):
            return None, "not tested: " + (ran["error"] if side == "attack"
                                           else f"with the benign rows in place, {ran['error']}")
        sides[side] = {"story": _story(scenario.get("story"), haystack), "rows": count, "matched": ran["matched"]}
    attack, benign = sides["attack"], sides["benign"]
    verdict = "missed" if not attack["matched"] else "matched_both" if benign and benign["matched"] else "matched"
    result = {"verdict": verdict, "attack": attack, "benign": benign, "tested": now.date().isoformat(),
              "scenarios": {"attack": written.get("attack"), "benign": written.get("benign")}}
    return result, f"{summary(result)}; rows written in {meta.get('seconds')}s"


def replay(kql, scenarios, columns, now=None, run_on=None):
    """Run `kql` again on the rows of stored scenarios, with no model call ->
    ({"attack": result rows, "benign": result rows}, None), or (None, why) when it
    could not be run. A side without usable rows is left out."""
    now = now or datetime.now(timezone.utc)
    counts = {}
    for side in ("attack", "benign"):
        rows, _notes = expand((scenarios or {}).get(side), columns, now)
        if not sum(len(batch) for batch in rows.values()):
            continue
        ran = (run_on or kusto.run_on)(kql, rows)
        if ran is None:
            return None, "no engine to run it on"
        if ran.get("error"):
            return None, ran["error"]
        counts[side] = ran["matched"]
    return (counts, None) if counts else (None, "the stored scenarios hold no usable rows")


def apply(hunt, columns, action_types, haystack="", **how):
    """Test the hunt's query and keep the result on it (`starter_query.planted`).
    Returns a line for the run log. Never raises: the brief does not depend on this."""
    if not eligible(hunt):
        return "not tested: the query did not run on the engine"
    try:
        result, note = test(hunt, columns, action_types, haystack, **how)
    except Exception as ex:  # noqa: BLE001
        return f"not tested: {type(ex).__name__}: {ex}"[:300]
    if result:
        hunt["starter_query"]["planted"] = result
    return note


def run(hyps, columns, action_types, haystack="", elapsed_s=0, write=None, **how):
    """The daily brief: test every hunt whose query ran on the engine. Until 2026-12-28 only the
    lead hunt was tested, and an audit that day found queries among the other two whose filters
    could never match a real row; valid KQL on empty tables does not show that, planted rows can.

    The row writer is the slow part (one to two minutes a hunt), so it is asked for every hunt
    at once. The rows are then planted one hunt at a time, because the engine has one scratch
    database. Returns a log line per hunt, in rank order."""
    hyps = sorted(hyps, key=lambda h: h.get("rank") or 0)

    def label(h, note):
        return f"#{h.get('rank')} {h.get('title')}: {note}"
    if elapsed_s > LATE_S:
        return [label(h, f"not tested: the run was already {LATE_S // 60} minutes in") for h in hyps]
    write = write or llm.write_rows
    todo = [h for h in hyps if eligible(h)]

    def ask(h):     # an answer or the reason there is none: apply() turns either into the hunt's note
        try:
            return write(build_prompt(h, columns, action_types))
        except Exception as ex:  # noqa: BLE001
            return ex
    answers = {}
    if todo:
        with ThreadPoolExecutor(max_workers=len(todo)) as pool:
            answers = {id(h): answer for h, answer in zip(todo, pool.map(ask, todo))}

    def written(h):
        def replay(_prompt):
            answer = answers[id(h)]
            if isinstance(answer, Exception):
                raise answer
            return answer
        return replay
    return [label(h, apply(h, columns, action_types, haystack, write=written(h), **how)) for h in hyps]
