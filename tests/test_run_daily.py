"""The daily driver's wiring. The run itself (collectors, Claude, mail) is exercised live."""

import argparse

import run_daily
from huntagent import kusto


def test_the_daily_run_has_an_engine_session_of_its_own(monkeypatch):
    seen = []
    monkeypatch.setattr(run_daily, "_run", lambda args: seen.append(kusto._active.name) or 0)
    assert run_daily.run(argparse.Namespace()) == 0
    assert seen == ["huntagent-kusto-daily"]
    assert kusto._active is None                       # and it is over when the run is


# --- 3.0 stage 3

def test_the_planted_row_test_can_be_switched_off_for_a_test_run():
    assert run_daily.parse_args(["--no-planted"]).no_planted is True
    assert run_daily.parse_args([]).no_planted is False


def test_the_text_version_says_what_the_planted_test_showed():
    planted = {"verdict": "matched", "tested": "2026-12-24", "attack": {"story": "s", "rows": 3, "matched": 1},
               "benign": {"story": "b", "rows": 2, "matched": 0}}
    hunt = {"rank": 1, "title": "T", "lane": "Endpoint (MDE)", "priority": "high", "hypothesis": "H", "tables": ["X"],
            "starter_query": {"kql": "X | take 1", "check": "engine", "rejected": False, "planted": planted}}
    text = run_daily.text_version({"landscape": "L", "hypotheses": [hunt]}, {}, None)
    assert "Planted-row test: matched the planted attack (1 result row from 3 planted rows)" in text
    assert "synthetic test rows, never on real data" in text



# --- 3.0 detection kit: a weekday run picks up one-word replies to the Friday roll-up

def test_a_live_daily_run_reads_kit_replies_and_a_test_run_does_not(monkeypatch, tmp_path):
    from datetime import date
    from huntagent import replies, state
    seen = []
    monkeypatch.setattr(replies, "sweep", lambda con, today, log: seen.append(today))
    con = state.connect(tmp_path / "t.db")
    run_daily.kit_replies(con, date(2026, 12, 28), run_daily.parse_args([]))
    for flags in (["--dry-run"], ["--no-email"]):
        run_daily.kit_replies(con, date(2026, 12, 28), run_daily.parse_args(flags))
    assert seen == [date(2026, 12, 28)]


def test_a_reply_check_that_blows_up_never_costs_the_brief(monkeypatch, tmp_path):
    from datetime import date
    from huntagent import replies, state

    def boom(con, today, log):
        raise RuntimeError("tracker tables are locked")
    monkeypatch.setattr(replies, "sweep", boom)
    run_daily.kit_replies(state.connect(tmp_path / "t.db"), date(2026, 12, 28), run_daily.parse_args([]))


# --- the logic audit of 2026-12-28: the hunts are read by a second call before repair and the card is settled last

def test_the_review_can_be_switched_off_for_a_test_run():
    assert run_daily.parse_args(["--no-review"]).no_review is True
    assert run_daily.parse_args([]).no_review is False


def _order(monkeypatch):
    from huntagent import grounding, repair, review
    seen = []
    monkeypatch.setattr(review, "run", lambda hyps, hay, tables, cols: seen.append("review") or ["#1: revised (1 fixed, 0 left open)"])
    monkeypatch.setattr(repair, "run", lambda hyps, hay, tables, cols: seen.append("repair") or [])
    monkeypatch.setattr(grounding, "settle_card", lambda h, tables, cols: seen.append(f"settle {h['rank']}") or ["step 2: moved to follow up"])
    return seen


def test_hunts_are_reviewed_then_repaired_then_their_cards_are_settled(monkeypatch):
    seen = _order(monkeypatch)
    run_daily.finish_hunts([{"rank": 1}, {"rank": 2}], "hay", {"T"}, {}, run_daily.parse_args([]))
    assert seen == ["review", "repair", "settle 1", "settle 2"]


def test_no_review_skips_only_the_review(monkeypatch):
    seen = _order(monkeypatch)
    run_daily.finish_hunts([{"rank": 1}], "hay", {"T"}, {}, run_daily.parse_args(["--no-review"]))
    assert seen == ["repair", "settle 1"]


def test_a_review_that_blows_up_never_costs_the_brief(monkeypatch):
    from huntagent import review
    seen = _order(monkeypatch)

    def boom(*a):
        raise KeyError("rank")
    monkeypatch.setattr(review, "run", boom)
    run_daily.finish_hunts([{"rank": 1}], "hay", {"T"}, {}, run_daily.parse_args([]))
    assert seen == ["repair", "settle 1"]


def test_the_text_version_carries_the_follow_up_the_blind_spots_and_the_logic_findings():
    hunt = {"rank": 1, "title": "T", "lane": "Endpoint (MDE)", "priority": "high", "hypothesis": "H", "tables": ["X"],
            "look_for": ["X: a"], "follow_up": ["Y: pivot on DeviceId"], "blind_spots": ["File reads are not logged."],
            "starter_query": {"kql": "X | take 1", "check": "parser", "rejected": False,
                              "logic_check": ["line 1: excludes by file name alone"]}}
    text = run_daily.text_version({"landscape": "L", "hypotheses": [hunt]}, {}, None)
    assert "Follow up by hand: Y: pivot on DeviceId" in text and "Cannot see: File reads are not logged." in text
    assert "Logic check: line 1: excludes by file name alone" in text
