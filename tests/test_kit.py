"""The detection kit: a comment-free copy of the nominated query that is kept only when it
behaves as the original did, and the folder the Friday nomination is filed in."""
import json
from datetime import date, datetime, timezone

import pytest

from huntagent import kit, kqlparse, kusto, readiness

COLS = {"DeviceProcessEvents": {"Timestamp": "datetime", "DeviceId": "string", "DeviceName": "string",
                                "ReportId": "long", "FileName": "string", "InitiatingProcessFileName": "string"}}
KQL = ('// what this catches\nDeviceProcessEvents   // the process table\n'
       '| where InitiatingProcessFileName =~ "w3wp.exe"\n| project Timestamp, ReportId, DeviceId, DeviceName')
BARE = 'DeviceProcessEvents\n| where InitiatingProcessFileName =~ "w3wp.exe"\n| project Timestamp, ReportId, DeviceId, DeviceName'
NOW = datetime(2026, 12, 25, 15, 0, tzinfo=timezone.utc)
SCENARIOS = {"attack": {"story": "w3wp started cmd.", "rows": [
                 {"table": "DeviceProcessEvents", "minutes_ago": 5,
                  "values": {"DeviceId": "d1", "DeviceName": "web-01", "InitiatingProcessFileName": "w3wp.exe"}}]},
             "benign": {"story": "explorer started notepad.", "rows": [
                 {"table": "DeviceProcessEvents", "minutes_ago": 5,
                  "values": {"DeviceId": "d2", "DeviceName": "ws-02", "InitiatingProcessFileName": "explorer.exe"}}]}}
PLANTED = {"verdict": "matched", "tested": "2026-12-25", "scenarios": SCENARIOS,
           "attack": {"story": "w3wp started cmd.", "rows": 1, "matched": 1},
           "benign": {"story": "explorer started notepad.", "rows": 1, "matched": 0}}


def parser(monkeypatch, bare=BARE, columns_of_bare=("Timestamp", "ReportId", "DeviceId", "DeviceName"), errors=()):
    """Stands in for the parser: KQL has two comments and `bare` is its copy without them."""
    def check(kql, columns):
        if kql == KQL:
            return {"errors": [], "columns": ["Timestamp", "ReportId", "DeviceId", "DeviceName"],
                    "tables": ["DeviceProcessEvents"], "operators": ["where", "project"], "windows": [],
                    "literals": [], "comments": 2, "bare": bare}
        return {"errors": list(errors), "columns": list(columns_of_bare), "tables": ["DeviceProcessEvents"],
                "operators": ["where", "project"], "windows": [], "literals": [], "comments": 0, "bare": kql}
    monkeypatch.setattr(kqlparse, "check", check)


def engine(monkeypatch, answers=None, error=None):
    """Stands in for the engine: `answers` maps the name of the device in the planted rows to a row count."""
    asked = []
    monkeypatch.setattr(kusto, "run", lambda kql: {"error": error})

    def run_on(kql, rows):
        asked.append(kql)
        device = rows["DeviceProcessEvents"][0]["DeviceName"]
        return {"error": None, "matched": (answers or {"web-01": 1, "ws-02": 0})[device]}
    return run_on, asked


def test_without_the_parser_there_is_no_copy():
    copy, note = kit.paste_copy({"kql": KQL}, COLS)
    assert copy is None and "no parser" in note


def test_a_query_without_comments_is_pasted_as_it_is(monkeypatch):
    parser(monkeypatch)
    copy, note = kit.paste_copy({"kql": BARE}, COLS)
    assert copy == {"kql": BARE, "comments": 0, "proof": "same"} and "no comments" in note


def test_a_query_that_never_ran_gets_a_copy_on_the_parser_s_word(monkeypatch):
    parser(monkeypatch)
    copy, note = kit.paste_copy({"kql": KQL, "check": "parser", "rejected": False}, COLS)
    assert copy == {"kql": BARE, "comments": 2, "proof": "parser"}


def test_a_copy_that_parses_to_different_columns_is_not_used(monkeypatch):
    parser(monkeypatch, columns_of_bare=["Timestamp", "DeviceName"])
    copy, note = kit.paste_copy({"kql": KQL, "check": "parser", "rejected": False}, COLS)
    assert copy is None and "does not parse to the same" in note


def test_a_copy_of_a_query_that_ran_must_run_too(monkeypatch):
    parser(monkeypatch)
    run_on, _ = engine(monkeypatch)
    copy, _ = kit.paste_copy({"kql": KQL, "check": "engine", "rejected": False}, COLS, run_on=run_on)
    assert copy["proof"] == "engine"
    engine(monkeypatch, error="Semantic error: nope")
    copy, note = kit.paste_copy({"kql": KQL, "check": "engine", "rejected": False}, COLS, run_on=run_on)
    assert copy is None and "Semantic error: nope" in note
    monkeypatch.setattr(kusto, "run", lambda kql: None)          # the engine is gone
    copy, note = kit.paste_copy({"kql": KQL, "check": "engine", "rejected": False}, COLS, run_on=run_on)
    assert copy is None and "no engine" in note


def test_a_copy_of_a_query_with_a_planted_test_must_reproduce_it(monkeypatch):
    parser(monkeypatch)
    run_on, asked = engine(monkeypatch)
    sq = {"kql": KQL, "check": "engine", "rejected": False, "planted": PLANTED}
    copy, note = kit.paste_copy(sq, COLS, now=NOW, run_on=run_on)
    assert copy == {"kql": BARE, "comments": 2, "proof": "planted"} and asked == [BARE, BARE]
    assert "same result on the planted rows" in note


def test_a_copy_that_answers_the_planted_rows_differently_is_not_used(monkeypatch):
    parser(monkeypatch)
    run_on, _ = engine(monkeypatch, answers={"web-01": 0, "ws-02": 0})
    sq = {"kql": KQL, "check": "engine", "rejected": False, "planted": PLANTED}
    copy, note = kit.paste_copy(sq, COLS, now=NOW, run_on=run_on)
    assert copy is None and "attack rows: 0 result rows, the original gave 1" in note


def test_paste_copy_never_raises(monkeypatch):
    def boom(kql, columns):
        raise RuntimeError("node fell over")
    monkeypatch.setattr(kqlparse, "check", boom)
    copy, note = kit.paste_copy({"kql": KQL}, COLS)
    assert copy is None and "RuntimeError" in note


# --- the folder

def nomination(paste=True, planted=True):
    sq = {"kql": KQL, "why_this_query": "w", "logic": ["l"], "tuning": ["t"], "warnings": [], "check": "engine",
          "rejected": False}
    if planted:
        sq["planted"] = PLANTED
    if paste:
        sq["paste"] = {"kql": BARE, "comments": 2, "proof": "planted"}
    nom = {"name": "IIS Worker Spawning a Shell!", "severity": "high", "rationale": "Seen on three days.",
           "attack": [{"id": "T1505.003", "name": "Web Shell"}], "tables": ["DeviceProcessEvents"],
           "starter_query": sq, "false_positives": ["app pools that shell out"],
           "validation_steps": ["Run it over 30 days."],
           "rule": {"frequency": "24h", "tactic": "Persistence", "techniques": ["T1505.003"],
                    "alert_title": "Shell from {{DeviceName}}", "alert_description": "A server process started a shell.",
                    "recommended_actions": ["Isolate the device."]}}
    nom["readiness"] = readiness.check(nom, {"errors": [], "columns": ["Timestamp", "ReportId", "DeviceId", "DeviceName"],
                                             "tables": ["DeviceProcessEvents"], "operators": ["where", "project"],
                                             "windows": []})
    return nom


SRC = [{"hid": "H1", "run_date": "2026-12-07", "rank": 1, "title": "IIS worker spawning shells"}]


def test_the_kit_id_is_the_week_and_the_name():
    assert kit.kit_id("2026-W52", nomination()) == "2026-W52_iis-worker-spawning-a-shell"


def test_the_kit_holds_the_paste_ready_query_the_draft_the_sheet_and_the_tests():
    files = kit.build("2026-W52", nomination(), SRC, date(2026, 12, 25))
    assert sorted(files) == ["draft.kql", "kit.json", "rule.kql", "sheet.md", "tests.json"]
    assert files["rule.kql"] == BARE + "\n"
    assert "// what this catches" in files["draft.kql"] and "Why this one" in files["draft.kql"]
    tests = json.loads(files["tests.json"])
    assert tests["expected"] == {"attack": 1, "benign": 0} and tests["scenarios"] == SCENARIOS
    meta = json.loads(files["kit.json"])
    assert (meta["id"], meta["week"], meta["created"]) == ("2026-W52_iis-worker-spawning-a-shell", "2026-W52", "2026-12-25")
    assert meta["query"] == {"file": "rule.kql", "comments_removed": 2, "proof": "planted"} and meta["ready"] is True


def test_the_sheet_is_readable_on_its_own():
    sheet = kit.build("2026-W52", nomination(), SRC, date(2026, 12, 25))["sheet.md"]
    for needle in ("# IIS Worker Spawning a Shell!", "Readiness: meets what Microsoft documents",
                   "Frequency: Every 24 hours", "Alert title: Shell from {{DeviceName}}", "Run it over 30 days.",
                   "app pools that shell out", "matched the planted attack", "synthetic", "150 alerts",
                   "H1 · 2026-12-07 #1 IIS worker spawning shells", "rule.kql"):
        assert needle in sheet, needle


def test_without_a_verified_copy_the_kit_carries_the_original_and_says_so():
    files = kit.build("2026-W52", nomination(paste=False), SRC, date(2026, 12, 25))
    assert files["rule.kql"] == KQL + "\n"
    assert json.loads(files["kit.json"])["query"] == {"file": "rule.kql", "comments_removed": 0, "proof": None}
    assert "comments left in" in files["sheet.md"]


def test_a_kit_without_a_planted_test_has_no_tests_file():
    files = kit.build("2026-W52", nomination(planted=False, paste=False), SRC, date(2026, 12, 25))
    assert "tests.json" not in files and "no planted-row test" in files["sheet.md"]


def test_a_kit_is_written_once_and_a_second_one_gets_its_own_folder(tmp_path):
    files = kit.build("2026-W52", nomination(), SRC, date(2026, 12, 25))
    first = kit.write(tmp_path, "2026-W52_iis-worker-spawning-a-shell", files)
    (tmp_path / first / "rule.kql").write_text("tuned by hand\n")
    second = kit.write(tmp_path, "2026-W52_iis-worker-spawning-a-shell", files)
    assert (first, second) == ("2026-W52_iis-worker-spawning-a-shell", "2026-W52_iis-worker-spawning-a-shell-2")
    assert (tmp_path / first / "rule.kql").read_text() == "tuned by hand\n"
    assert json.loads((tmp_path / second / "kit.json").read_text())["id"] == second
    assert kit.free_id(tmp_path, "2026-W52_iis-worker-spawning-a-shell") == "2026-W52_iis-worker-spawning-a-shell-3"


def test_a_preview_folder_is_replaced_each_time(tmp_path):
    files = kit.build("2026-W52", nomination(), SRC, date(2026, 12, 25))
    kit.write_preview(tmp_path / "last_kit", files)
    (tmp_path / "last_kit" / "stale.txt").write_text("x")
    kit.write_preview(tmp_path / "last_kit", {"rule.kql": "T\n"})
    assert sorted(p.name for p in (tmp_path / "last_kit").iterdir()) == ["rule.kql"]


def test_retest_replays_the_kit_s_rows_against_the_query_in_the_folder(tmp_path, monkeypatch):
    kid = kit.write(tmp_path, "k", kit.build("2026-W52", nomination(), SRC, date(2026, 12, 25)))
    run_on, asked = engine(monkeypatch)
    ok, lines = kit.retest(tmp_path / kid, COLS, now=NOW, run_on=run_on)
    assert ok and asked == [BARE + "\n", BARE + "\n"]
    assert lines == ["attack rows: 1 result row, expected 1: same", "benign rows: 0 result rows, expected 0: same"]
    (tmp_path / kid / "rule.kql").write_text("DeviceProcessEvents | take 0\n")
    run_on, _ = engine(monkeypatch, answers={"web-01": 0, "ws-02": 0})
    ok, lines = kit.retest(tmp_path / kid, COLS, now=NOW, run_on=run_on)
    assert not ok and lines[0] == "attack rows: 0 result rows, expected 1: DIFFERENT"


def test_retest_says_when_it_cannot_run(tmp_path):
    kid = kit.write(tmp_path, "k", kit.build("2026-W52", nomination(planted=False, paste=False), SRC, date(2026, 12, 25)))
    ok, lines = kit.retest(tmp_path / kid, COLS)
    assert ok is None and "no tests.json" in lines[0]
    kid = kit.write(tmp_path, "k2", kit.build("2026-W52", nomination(), SRC, date(2026, 12, 25)))
    ok, lines = kit.retest(tmp_path / kid, COLS, run_on=lambda kql, rows: None)
    assert ok is None and "no engine" in lines[0]


@pytest.mark.real_parser
@pytest.mark.skipif(not kqlparse.installed(), reason="kql parser not installed")
def test_real_the_parser_s_copy_of_a_real_query_is_accepted():
    copy, note = kit.paste_copy({"kql": KQL, "check": "parser", "rejected": False}, COLS)
    assert copy == {"kql": BARE, "comments": 2, "proof": "parser"}, note


def test_the_sheet_ends_with_how_to_say_what_became_of_the_kit():
    sheet = kit.build("2026-W52", nomination(), SRC, date(2026, 12, 25))["sheet.md"]
    tail = sheet[sheet.index("## 4."):]
    assert "reply to the roll-up email with one word: built, dropped or later" in tail
    assert "python3 tools/kit.py mark 2026-W52_" in tail and "2027-01-08" in tail
    assert "Only the word and the date are kept" in tail
