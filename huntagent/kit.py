"""The detection kit: the Friday nomination as a folder the analyst can work from.

    kits/<week>_<name>/
        rule.kql     the query to paste into Advanced hunting, without comments when
                     a comment-free copy was shown to behave as the original did
        draft.kql    the commented original with the reasoning above it
        sheet.md     the rule's settings in the order of Defender's custom detection
                     wizard, the readiness check, and what to do before turning it on
        tests.json   the planted rows of the Friday test and the result they gave
        kit.json     what this kit is, for tools/kit.py and the tracker

A kit is written once, when its roll-up is emailed, and no later run rewrites
it (the hunt library, by contrast, is rebuilt from the database every day), so
the query in it can be tuned by hand. `python3 tools/kit.py test <kit>` runs
the stored rows against whatever rule.kql holds now.

Nothing here talks to a tenant, and nothing comes back from one: a kit is
copied into Defender by hand.
"""

import json
import shutil
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from . import grounding, kqlparse, kusto, library, planted, readiness, tracker

_NO_COPY = "no comment-free copy: "
_PROOF = {
    "planted": "it gave the same result on the planted rows as the commented original",
    "engine": "it returns the same columns as the commented original and ran on the local engine",
    "parser": "it parses to the same result columns as the commented original; neither was run",
}
_LEFT_IN = "The query is shown with its comments left in: a comment-free copy could not be verified."


def _rows(n):
    return f"{n} result row{'' if n == 1 else 's'}"


def _paste_copy(sq, columns, now, run_on):
    kql = sq.get("kql") or ""
    parsed = kqlparse.check(kql, columns) if kql.strip() else None
    if parsed is None:
        return None, _NO_COPY + "there was no parser to cut the comments with"
    if parsed.get("errors"):
        return None, _NO_COPY + "the query does not parse"
    count, bare = parsed.get("comments"), parsed.get("bare")
    if count == 0:
        return {"kql": kql, "comments": 0, "proof": "same"}, "the query has no comments: it is pasted as it is"
    if not count or not (bare or "").strip():
        return None, _NO_COPY + "the parser could not separate the comments"
    again = kqlparse.check(bare, columns)
    if (not again or again.get("errors") or again.get("comments") != 0
            or any(again.get(k) != parsed.get(k) for k in ("columns", "tables", "operators"))):
        return None, _NO_COPY + "without its comments the query does not parse to the same result"
    proof = "parser"
    if grounding.ran(sq):       # the original ran, so the copy has to: it must not be shown as less tested than it is
        ran = kusto.run(bare)
        if ran is None:
            return None, _NO_COPY + "the original ran on the engine and there is no engine to run the copy on"
        if ran.get("error"):
            return None, _NO_COPY + f"the engine refused it ({ran['error']})"
        proof = "engine"
    result = sq.get("planted") or {}
    if result.get("attack") and result.get("scenarios"):
        counts, why = planted.replay(bare, result["scenarios"], columns, now, run_on)
        if counts is None:
            return None, _NO_COPY + f"its planted-row test could not be repeated ({why})"
        for side in ("attack", "benign"):
            before = (result.get(side) or {}).get("matched")
            if before is not None and counts.get(side) != before:
                return None, _NO_COPY + f"{side} rows: {_rows(counts.get(side, 0))}, the original gave {before}"
        proof = "planted"
    return {"kql": bare, "comments": count, "proof": proof}, f"comment-free copy ({count} comments removed): {_PROOF[proof]}"


def paste_copy(sq, columns, now=None, run_on=None):
    """The nominated query without its comments, for the wizard -> (copy | None, log line).
    The copy is cut along the parser's own tokens (kql/bind.js) and kept only when it reaches
    the stage the original reached: it parses to the same result, runs if the original ran,
    and repeats the planted-row result if there was one. `copy` is {"kql", "comments",
    "proof"}; None means the original is pasted, comments and all. Never raises."""
    try:
        return _paste_copy(sq or {}, columns, now, run_on)
    except Exception as ex:  # noqa: BLE001
        return None, (_NO_COPY + f"{type(ex).__name__}: {ex}")[:300]


def copy_note(sq):
    """One sentence for the reader about the query they are shown ("" when there is nothing to say)."""
    copy = (sq or {}).get("paste")
    if not copy:
        return _LEFT_IN
    if copy.get("proof") == "same":
        return ""
    return f"Comment-free copy for the wizard: {_PROOF.get(copy.get('proof'), 'checked')}."


def pasted(sq):
    """The query text the analyst is given to paste."""
    return ((sq or {}).get("paste") or {}).get("kql") or (sq or {}).get("kql") or ""


def kit_id(week, nom):
    return f"{week}_{library.slug(nom.get('name'))}"


def free_id(root, wanted):
    """`wanted`, or the first of wanted-2, wanted-3, ... that has no folder yet."""
    root, n, name = Path(root), 1, wanted
    while (root / name).exists():
        n += 1
        name = f"{wanted}-{n}"
    return name


def _sheet(week, nom, sources, created):
    sq = nom.get("starter_query") or {}
    result = sq.get("planted") or {}
    out = [f"# {nom.get('name')}", "", f"Hunt Roll-up {week} · detection kit · created {created}", "",
           " ".join(str(nom.get("rationale") or "").split()), ""]
    if sources:
        out += ["Merged from these hunts:"]
        out += [f"- {(s['hid'] + ' · ') if s.get('hid') else ''}{s.get('run_date')} #{s.get('rank')} {s.get('title')}"
                for s in sources]
        out.append("")
    out += ["## 1. The query", "",
            "Paste `rule.kql` into Advanced hunting, run it, then choose Create detection rule. `draft.kql` holds "
            "the commented original with the reasoning behind each stage.", ""]
    note = copy_note(sq)
    if note:
        out += [note, ""]
    if result.get("attack"):
        out += [f"Planted-row test ({result.get('tested', '?')}): {planted.summary(result)}. The rows are synthetic and "
                "were written by a model from the detection's description: a match shows the logic hangs together, "
                "not that it fires on real telemetry, and it says nothing about noise. `tests.json` holds the rows; "
                "`python3 tools/kit.py test <this folder>` runs them against rule.kql again.", ""]
    else:
        out += ["There was no planted-row test for this query, so there is no tests.json.", ""]
    out += ["## 2. The wizard"]
    lines = readiness.sheet_lines(nom)
    if not lines:
        out += ["", "This nomination carries no rule settings."]
    for ln in lines[1:]:                    # [0] is the title; then the verdict, then a heading and its fields per step
        if ln.startswith("  "):
            out.append("- " + ln.strip())
        else:
            out += ["", ln + (":" if not ln.startswith("Readiness") else "")]
    verdict = nom.get("readiness") or {}
    notes = [i["text"] for i in verdict.get("items") or [] if i["ok"] is None]
    out += [""] + [f"Note: the query {n}." for n in notes]
    out += ["", f"Not checked: volume. One run raises at most {readiness.ALERT_CAP} alerts, and only the tenant shows "
            "whether this query stays under that.", "", "## 3. Before you turn it on", ""]
    out += [f"{n}. {step}" for n, step in enumerate(nom.get("validation_steps") or [], 1)]
    out += ["", "Likely false positives:"] + [f"- {fp}" for fp in nom.get("false_positives") or []]
    stale = (created + timedelta(days=tracker.STALE_DAYS)).isoformat() if isinstance(created, date) else "day 14"
    where = str(nom.get("kit") or "")          # "kits/<id>" once the run knows the folder; a resend's ends in -2
    filed = Path(where).name if where.startswith("kits/") else kit_id(week, nom)
    out += ["", "## 4. When it is built, or not", "",
            "Say what became of this kit: reply to the roll-up email with one word: built, dropped or later "
            f"(later keeps it open another {tracker.STALE_DAYS} days). On the server the same is "
            f"`python3 tools/kit.py mark {filed} built`. Only the word and the date are kept. While this "
            f"kit is open the roll-up nominates nothing new; with no word it goes stale on {stale}."]
    return "\n".join(out).rstrip() + "\n"


def build(week, nom, sources, created):
    """-> {file name: text} for one nomination. `created` is the date its roll-up goes out."""
    sq = nom.get("starter_query") or {}
    copy = sq.get("paste") or {}
    result = sq.get("planted") or {}
    files = {"rule.kql": pasted(sq).rstrip("\n") + "\n",
             "draft.kql": library.render_nomination(week, nom, sources)[1],
             "sheet.md": _sheet(week, nom, sources, created)}
    if result.get("attack") and result.get("scenarios"):
        files["tests.json"] = json.dumps({
            "query": "rule.kql", "tested": result.get("tested"),
            "what": "Synthetic rows a model wrote from the detection's description, without seeing the query's "
                    "logic. `expected` is how many result rows the query gave for each set on the day.",
            "expected": {side: result[side]["matched"] for side in ("attack", "benign") if result.get(side)},
            "scenarios": result["scenarios"]}, indent=2) + "\n"
    verdict = nom.get("readiness") or {}
    files["kit.json"] = json.dumps({
        "id": kit_id(week, nom), "week": week, "name": nom.get("name"), "created": str(created),
        "severity": nom.get("severity"), "ready": verdict.get("ready") if verdict.get("checked") else None,
        "readiness": readiness.verdict_line(verdict),
        "query": {"file": "rule.kql", "comments_removed": copy.get("comments", 0), "proof": copy.get("proof")},
        "planted": planted.summary(result) or None, "rule": nom.get("rule")}, indent=2) + "\n"
    return files


def _put(folder, files, final_id=None):
    for name, text in files.items():
        if name == "kit.json" and final_id:
            text = json.dumps(dict(json.loads(text), id=final_id), indent=2) + "\n"
        (folder / name).write_text(text)


def write(root, wanted, files):
    """File a kit under `root` in a folder of its own -> the id it got. A folder that is
    already there is never touched: a second kit of the same name gets `-2`."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    final = free_id(root, wanted)
    (root / final).mkdir()
    _put(root / final, files, final)
    return final


def write_preview(folder, files):
    """A preview's kit: one folder, replaced each time, outside the kits."""
    folder = Path(folder)
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    _put(folder, files)


def retest(folder, columns, now=None, run_on=None):
    """Run a kit's stored rows against the query its folder holds now -> (ok, lines):
    ok is True when every set gives the result rows it gave on the day, False when one
    differs, None when the test could not be run."""
    folder = Path(folder)
    if not (folder / "tests.json").exists():
        return None, ["no tests.json in this kit: its nomination had no planted-row test"]
    tests = json.loads((folder / "tests.json").read_text())
    kql = (folder / tests.get("query", "rule.kql")).read_text()
    counts, why = planted.replay(kql, tests.get("scenarios"), columns, now or datetime.now(timezone.utc), run_on)
    if counts is None:
        return None, [f"not run: {why}"]
    lines, ok = [], True
    for side, expected in (tests.get("expected") or {}).items():
        same = counts.get(side) == expected
        ok = ok and same
        lines.append(f"{side} rows: {_rows(counts.get(side, 0))}, expected {expected}: {'same' if same else 'DIFFERENT'}")
    return ok, lines
