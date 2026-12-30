from datetime import date, datetime, timedelta, timezone

from huntagent import state

NOW = datetime(2026, 11, 2, 14, 0, tzinfo=timezone.utc)   # a Monday, 09:00 ET


def con(tmp_path):
    return state.connect(tmp_path / "t.db")


def test_first_run_window_is_24h(tmp_path):
    assert state.window_start(con(tmp_path), NOW) == NOW - timedelta(hours=24)


def test_monday_window_covers_weekend(tmp_path):
    c = con(tmp_path)
    friday = NOW - timedelta(days=3)
    state.record_run(c, "2026-10-30", friday, "sent", since=friday - timedelta(hours=24), until=friday)
    assert state.window_start(c, NOW) == friday


def test_window_covers_the_whole_gap_after_an_outage(tmp_path):
    # the server was off for 10 days: nothing published in that time may be skipped
    c = con(tmp_path)
    old = NOW - timedelta(days=10)
    state.record_run(c, "2026-10-23", old, "sent", since=old - timedelta(days=1), until=old)
    assert state.window_start(c, NOW) == old


def test_window_capped_at_14_days(tmp_path):
    c = con(tmp_path)
    old = NOW - timedelta(days=40)
    state.record_run(c, "2026-09-23", old, "sent", since=old, until=old)
    assert state.window_start(c, NOW) == NOW - timedelta(days=14)


def test_missed_weekdays_counts_briefs_lost_between_two_runs():
    d = date.fromisoformat
    assert state.missed_weekdays(d("2026-10-30"), d("2026-11-02")) == 0   # Fri -> Mon: a normal weekend
    assert state.missed_weekdays(d("2026-12-22"), d("2026-12-23")) == 0   # consecutive days
    assert state.missed_weekdays(d("2026-11-16"), d("2026-11-18")) == 1   # Tue Nov 17 lost
    assert state.missed_weekdays(d("2026-12-07"), d("2026-12-17")) == 7   # the December outage
    assert state.missed_weekdays(d("2026-12-23"), d("2026-12-23")) == 0   # second run the same day


def test_failed_runs_do_not_advance_window(tmp_path):
    c = con(tmp_path)
    friday = NOW - timedelta(days=3)
    state.record_run(c, "2026-10-30", friday, "sent", since=friday, until=friday)
    state.record_run(c, "2026-10-31", NOW - timedelta(days=2), "failed",
                     since=friday, until=NOW - timedelta(days=2))
    assert state.window_start(c, NOW) == friday


def test_already_delivered(tmp_path):
    c = con(tmp_path)
    assert not state.already_delivered(c, "2026-11-02")
    state.record_run(c, "2026-11-02", NOW, "failed")
    assert not state.already_delivered(c, "2026-11-02")
    state.record_run(c, "2026-11-02", NOW, "degraded")
    assert state.already_delivered(c, "2026-11-02")


def test_recent_hypotheses_excludes_today_and_old(tmp_path):
    c = con(tmp_path)
    h = {"rank": 1, "title": "t", "hypothesis": "x", "attack": [{"id": "T1059.001"}], "tables": [], "priority": "high"}
    state.save_hypotheses(c, "2026-10-01", [dict(h, title="old")])
    state.save_hypotheses(c, "2026-10-30", [dict(h, title="friday")])
    state.save_hypotheses(c, "2026-11-02", [dict(h, title="today")])
    got = state.recent_hypotheses(c, "2026-11-02", days=21)
    assert [r["title"] for r in got] == ["friday"]
    assert got[0]["attack"] == ["T1059.001"]


# --- reading hunts back (hunt library, Friday roll-up)

def _h(rank, title):
    return {"rank": rank, "title": title, "hypothesis": "x", "attack": [{"id": "T1059.001"}], "tables": [],
            "priority": "high"}


def test_hunts_between_returns_payloads_with_their_date_oldest_first(tmp_path):
    c = con(tmp_path)
    state.save_hypotheses(c, "2026-12-22", [_h(2, "b"), _h(1, "a")])
    state.save_hypotheses(c, "2026-12-23", [_h(1, "c")])
    state.save_hypotheses(c, "2026-11-01", [_h(1, "too old")])
    got = state.hunts_between(c, "2026-12-01", "2026-12-23")
    assert [(h["run_date"], h["rank"], h["title"]) for h in got] == [
        ("2026-12-22", 1, "a"), ("2026-12-22", 2, "b"), ("2026-12-23", 1, "c")]


def test_hunts_between_keeps_only_the_last_send_of_a_resent_day(tmp_path):
    c = con(tmp_path)
    state.save_hypotheses(c, "2026-12-23", [_h(1, "first send")])
    state.save_hypotheses(c, "2026-12-23", [_h(1, "--force resend")])
    assert [h["title"] for h in state.hunts_between(c, "2026-12-23", "2026-12-23")] == ["--force resend"]


def test_rollup_ledger_is_one_per_week_and_remembers_nominations(tmp_path):
    c = con(tmp_path)
    assert not state.rollup_sent(c, "2026-W52") and state.past_nominations(c) == []
    state.record_rollup(c, "2026-W51", NOW, "sent", "IIS worker spawning shells", {"x": 1})
    state.record_rollup(c, "2026-W52", NOW, "dry", "Device-code sign-in then bulk download", {"x": 2})
    state.record_rollup(c, "2026-W52", NOW, "degraded", None, {})
    assert state.rollup_sent(c, "2026-W51") and state.rollup_sent(c, "2026-W52")
    assert not state.rollup_sent(c, "2026-W53")
    # only roll-ups that were actually emailed with a nomination count as "already nominated"
    assert state.past_nominations(c) == [{"week": "2026-W51", "name": "IIS worker spawning shells"}]


def test_sent_rollups_returns_emailed_nominations_with_their_payload(tmp_path):
    c = con(tmp_path)
    state.record_rollup(c, "2026-W51", NOW, "sent", "IIS worker spawning shells", {"nomination": {"name": "a"}})
    state.record_rollup(c, "2026-W52", NOW, "dry", "x", {"nomination": {"name": "b"}})
    state.record_rollup(c, "2026-W52", NOW, "degraded", None, {})
    assert state.sent_rollups(c) == [{"week": "2026-W51", "payload": {"nomination": {"name": "a"}}}]


# --- review 2026-12-23: resending a week

def test_past_nominations_can_leave_out_the_week_being_rolled_up(tmp_path):
    c = con(tmp_path)
    state.record_rollup(c, "2026-W51", NOW, "sent", "IIS worker spawning shells", {})
    state.record_rollup(c, "2026-W52", NOW, "sent", "Server process spawning a shell", {})
    assert state.past_nominations(c, exclude_week="2026-W52") == [
        {"week": "2026-W51", "name": "IIS worker spawning shells"}]


def test_a_resent_week_keeps_only_its_last_nomination(tmp_path):
    c = con(tmp_path)
    state.record_rollup(c, "2026-W51", NOW, "sent", "older week", {"nomination": {"name": "older week"}})
    state.record_rollup(c, "2026-W52", NOW, "sent", "first send", {"nomination": {"name": "first send"}})
    state.record_rollup(c, "2026-W52", NOW, "sent", "--force resend", {"nomination": {"name": "--force resend"}})
    assert [(r["week"], r["payload"]["nomination"]["name"]) for r in state.sent_rollups(c)] == [
        ("2026-W51", "older week"), ("2026-W52", "--force resend")]
    assert [n["name"] for n in state.past_nominations(c)] == ["--force resend", "older week"]
