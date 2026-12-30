"""The Friday driver end to end, with the model call and the mailer replaced."""

import argparse
from datetime import date

import pytest

import run_rollup
from huntagent import config, llm, mailer, replies, rollup, state, tracker

FRIDAY = date(2026, 12, 25)


def hunt(rank, title, attack):
    return {"rank": rank, "title": title, "lane": "Endpoint (MDE)", "priority": "high", "confidence": "medium",
            "hypothesis": f"If {title} is active we would see it.",
            "attack": [{"id": a, "name": f"name of {a}"} for a in attack], "tables": ["DeviceProcessEvents"],
            "coverage": {"status": "gap", "note": "nothing covers it"}, "is_follow_up": False,
            "starter_query": {"kql": "DeviceProcessEvents\n| project Timestamp, DeviceName, FileName",
                              "why_this_query": "w", "logic": [], "tuning": []}}


def answer(prompt):
    return {"summary": "IIS keeps coming back.",
            "themes": [{"name": "IIS post-exploitation", "hunt_ids": ["H1", "H2"], "attack_ids": ["T1190"],
                        "why_recurring": "two campaigns", "pack_coverage": "gap"}],
            "nomination": {"name": "IIS worker process spawning a shell", "theme": "IIS post-exploitation",
                           "severity": "high", "rationale": "Seen on two separate days.",
                           "attack": [{"id": "T1505.003", "name": "Web Shell"}], "tables": ["DeviceProcessEvents"],
                           "source_hunt_ids": ["H1", "H2"],
                           "starter_query": {"kql": 'DeviceProcessEvents\n| where InitiatingProcessFileName =~ "w3wp.exe"'
                                                    "\n| project Timestamp, DeviceName, FileName",
                                             "why_this_query": "w", "logic": ["l"], "tuning": ["t"]},
                           "false_positives": ["app pools that shell out"],
                           "validation_steps": ["Run over 30 days"]},
            "runners_up": []}, {"model": "claude-opus-5-6", "seconds": 1.0}


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "STATE_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "hunt.db")
    monkeypatch.setattr(config, "LAST_ROLLUP", tmp_path / "last_rollup.html")
    monkeypatch.setattr(config, "LIBRARY_DIR", tmp_path / "library")
    monkeypatch.setattr(config, "KITS_DIR", tmp_path / "kits")
    monkeypatch.setattr(config, "LAST_KIT", tmp_path / "last_kit")
    sent, prompts = [], []

    def send_html(subject, html, text, trackable=False):
        sent.append((subject, html, text))
        return f"<roll{len(sent)}@hunt-agent.invalid>" if trackable else None
    monkeypatch.setattr(mailer, "send_html", send_html)

    def ask(prompt):
        prompts.append(prompt)
        return answer(prompt)
    monkeypatch.setattr(rollup, "ask", ask)
    con = state.connect(config.DB_PATH)
    state.save_hypotheses(con, "2026-12-07", [hunt(1, "IIS worker spawning shells", ["T1190"])])
    state.save_hypotheses(con, "2026-12-22", [hunt(2, "Agentic IIS web shell", ["T1190", "T1505.003"])])
    state.save_hypotheses(con, "2026-11-20", [hunt(1, "Outside the four-week window", ["T1003.001"])])
    return argparse.Namespace(sent=sent, prompts=prompts, con=con, dir=tmp_path)


def args(*flags):
    return run_rollup.parse_args(list(flags))


def test_friday_run_emails_the_roll_up_and_files_the_nomination(box):
    assert run_rollup.run(args(), today=FRIDAY) == 0
    (subject, html, text), = box.sent
    assert subject == "Hunt Roll-up — week of Dec 21"
    assert "IIS worker process spawning a shell" in html and "w3wp.exe" in text
    assert "Outside the four-week window" not in box.prompts[0] and "Agentic IIS web shell" in box.prompts[0]
    assert state.rollup_sent(box.con, "2026-W52")
    assert state.past_nominations(box.con) == [{"week": "2026-W52", "name": "IIS worker process spawning a shell"}]
    draft = box.dir / "library" / "nominations" / "2026-W52_iis-worker-process-spawning-a-shell.kql"
    assert "H1 · 2026-12-07 #1 IIS worker spawning shells" in draft.read_text()
    # the email points at the kit, which holds the same draft beside the query to paste
    assert "hunt-agent/kits/2026-W52_iis-worker-process-spawning-a-shell/" in html
    assert (box.dir / "kits" / "2026-W52_iis-worker-process-spawning-a-shell" / "draft.kql").read_text() == draft.read_text()
    assert (box.dir / "library" / "INDEX.md").exists()


def test_one_roll_up_per_week_unless_forced(box):
    run_rollup.run(args(), today=FRIDAY)
    run_rollup.run(args(), today=date(2026, 12, 26))
    assert len(box.sent) == 1
    run_rollup.run(args("--force"), today=date(2026, 12, 26))
    assert len(box.sent) == 2


def test_past_nominations_are_fed_back_to_the_model(box):
    run_rollup.run(args(), today=FRIDAY)
    state.save_hypotheses(box.con, "2026-12-30", [hunt(1, "Something new", ["T1059.001"])])
    run_rollup.run(args(), today=date(2027, 1, 1))
    assert "2026-W52: IIS worker process spawning a shell" in box.prompts[1]


def test_no_email_run_is_a_preview_that_uses_up_nothing(box):
    assert run_rollup.run(args("--no-email"), today=FRIDAY) == 0
    assert box.sent == [] and not state.rollup_sent(box.con, "2026-W52")
    assert "IIS worker process spawning a shell" in (box.dir / "last_rollup.html").read_text()
    assert "w3wp.exe" in (box.dir / "last_nomination.kql").read_text()
    assert not (box.dir / "library" / "nominations").exists()
    assert state.past_nominations(box.con) == []


def test_claude_failure_still_sends_the_numbers(box, monkeypatch):
    def boom(prompt):
        raise llm.LLMError("timed out after 900s")
    monkeypatch.setattr(rollup, "ask", boom)
    assert run_rollup.run(args(), today=FRIDAY) == 0
    (subject, html, _), = box.sent
    assert subject == "Hunt Roll-up — week of Dec 21 (numbers only)"
    assert "timed out after 900s" in html and "T1190" in html
    assert state.rollup_sent(box.con, "2026-W52") and state.past_nominations(box.con) == []


def test_a_run_after_a_friday_outage_is_filed_under_the_week_it_missed(box):
    run_rollup.run(args(), today=date(2026, 12, 28))        # Monday: the server was off on Friday
    assert box.sent[0][0] == "Hunt Roll-up — week of Dec 21"
    assert state.rollup_sent(box.con, "2026-W52") and not state.rollup_sent(box.con, "2026-W53")


def test_nothing_to_roll_up_sends_nothing(box):
    assert run_rollup.run(args(), today=date(2027, 3, 5)) == 0
    assert box.sent == [] and box.prompts == []


def test_a_forced_resend_is_not_told_to_avoid_its_own_week(box):
    run_rollup.run(args(), today=FRIDAY)
    run_rollup.run(args("--force"), today=FRIDAY)
    assert "IIS worker process spawning a shell" not in box.prompts[1].split("<already_nominated>")[1].split(
        "</already_nominated>")[0]
    drafts = list((box.dir / "library" / "nominations").iterdir())
    assert len(drafts) == 1


# --- 3.0 stage 2: the nominated query is run on the local engine, in a container of the roll-up's own

def test_the_nominated_query_is_run_on_the_engine_and_the_container_is_removed(box, monkeypatch):
    from huntagent import kqlparse, kusto
    from tests.test_kusto import Docker, Http
    docker = Docker()
    monkeypatch.setattr(kusto, "_docker", docker)
    monkeypatch.setattr(kusto, "_http", Http())
    monkeypatch.setattr(kqlparse, "check", lambda kql, columns: {"errors": [], "columns": []})
    assert run_rollup.run(args("--no-email"), today=FRIDAY) == 0
    name = "huntagent-kusto-rollup"
    assert [c[c.index("--name") + 1] for c in docker.did("run")] == [name]
    assert docker.calls[-1] == ("rm", "-f", name) and kusto._active is None
    html = (box.dir / "last_rollup.html").read_text()
    assert "Ran without error on a local Kusto engine" in html and "never on real data" in html
    kql_file = (box.dir / "last_nomination.kql").read_text()
    assert "Query check (run on a local Kusto engine, empty tables): clean" in kql_file


# --- 3.0 stage 3: the nominated query gets the planted-row test

WRITTEN = {"attack": {"story": "On web-01, w3wp.exe started cmd.exe.", "shared": {"DeviceName": "web-01"},
                      "rows": [{"table": "DeviceProcessEvents", "minutes_ago": 30,
                                "values": {"FileName": "cmd.exe", "InitiatingProcessFileName": "w3wp.exe"}}]},
           "benign": {"story": "On web-02, w3wp.exe ran the C# compiler.", "shared": {"DeviceName": "web-02"},
                      "rows": [{"table": "DeviceProcessEvents", "minutes_ago": 30,
                                "values": {"FileName": "csc.exe", "InitiatingProcessFileName": "w3wp.exe"}}]}}


def on_engine(monkeypatch, http):
    from huntagent import kqlparse, kusto
    from tests.test_kusto import Docker
    docker = Docker()
    monkeypatch.setattr(kusto, "_docker", docker)
    monkeypatch.setattr(kusto, "_http", http)
    monkeypatch.setattr(kqlparse, "check", lambda kql, columns: {"errors": [], "columns": []})
    return docker


def writer(monkeypatch, answer=None, error=None):
    prompts = []

    def write_rows(prompt):
        prompts.append(prompt)
        if error:
            raise llm.LLMError(error)
        return answer or WRITTEN, {"seconds": 60.0}
    monkeypatch.setattr(llm, "write_rows", write_rows)
    return prompts


def test_the_nominated_query_is_tested_on_planted_rows_and_the_result_goes_everywhere(box, monkeypatch):
    from tests.test_kusto import Planting
    http = Planting(matched=1)
    on_engine(monkeypatch, http)
    prompts = writer(monkeypatch)
    assert run_rollup.run(args(), today=FRIDAY) == 0
    assert len(prompts) == 1 and "Title: IIS worker process spawning a shell" in prompts[0]
    assert "- app pools that shell out" in prompts[0] and 'InitiatingProcessFileName =~ "w3wp.exe"' not in prompts[0]
    planted_rows = [b["csl"] for u, b in http.calls if b["csl"].startswith(".ingest inline into table DeviceProcessEvents")]
    assert len(planted_rows) == 2 and '"cmd.exe"' in planted_rows[0] and '"csc.exe"' in planted_rows[1]
    subject, html, text = box.sent[0]
    assert "Planted-row test: matched the planted attack (1 result row from 1 planted row) and also the benign" in html
    assert "On web-01, w3wp.exe started cmd.exe." in html and "synthetic" in html
    assert "Planted-row test: matched the planted attack" in text
    draft = next((box.dir / "library" / "nominations").iterdir()).read_text()
    assert "Planted-row test (20" in draft and "synthetic test rows, never on real data" in draft
    stored = box.con.execute("SELECT payload FROM rollups").fetchone()["payload"]
    assert '"scenarios"' in stored and '"matched_both"' in stored


def test_no_planted_skips_the_row_writer(box, monkeypatch):
    from tests.test_kusto import Planting
    on_engine(monkeypatch, Planting())
    prompts = writer(monkeypatch)
    assert run_rollup.run(args("--no-email", "--no-planted"), today=FRIDAY) == 0
    assert prompts == [] and "Planted-row" not in (box.dir / "last_rollup.html").read_text()


def test_a_row_writer_that_fails_costs_the_roll_up_nothing(box, monkeypatch):
    from tests.test_kusto import Planting
    on_engine(monkeypatch, Planting())
    writer(monkeypatch, error="timed out after 240s")
    assert run_rollup.run(args(), today=FRIDAY) == 0
    subject, html, text = box.sent[0]
    assert "Planted-row" not in html and "Ran without error on a local Kusto engine" in html
    assert "(numbers only)" not in subject


def test_a_nominated_query_that_did_not_run_on_the_engine_gets_no_planted_test(box, monkeypatch):
    prompts = writer(monkeypatch)
    assert run_rollup.run(args("--no-email"), today=FRIDAY) == 0            # no engine in this test
    assert prompts == []



# --- 3.0 detection kit: the roll-up carries a rule sheet

RULE = {"frequency": "24h", "tactic": "Persistence", "techniques": ["T1505.003"],
        "alert_title": "Shell from {{DeviceName}}", "alert_description": "A server process started a shell.",
        "recommended_actions": ["Isolate the device.", "Read the parent command line."]}


def with_rule(monkeypatch, kql=None):
    """The model also returns rule settings, as it does since the kit."""
    inner = rollup.ask               # the fixture's, which records the prompt

    def ask(prompt):
        out, meta = inner(prompt)
        out["nomination"]["rule"] = dict(RULE)
        if kql:
            out["nomination"]["starter_query"]["kql"] = kql
        return out, meta
    monkeypatch.setattr(rollup, "ask", ask)


def test_the_rule_sheet_reaches_the_email_in_html_and_plain_text(box, monkeypatch):
    with_rule(monkeypatch)
    assert run_rollup.run(args(), today=FRIDAY) == 0
    _, html, text = box.sent[0]
    assert "Rule sheet" in html and "Every 24 hours" in html and "Shell from {{DeviceName}}" in html
    assert "Rule sheet, in the order of Defender's custom detection wizard" in text
    assert "    Frequency: Every 24 hours" in text and "  Readiness: not checked" in text


# --- 3.0 detection kit: a sent nomination is filed as a kit

KIT = "2026-W52_iis-worker-process-spawning-a-shell"


def test_a_sent_roll_up_files_a_kit_and_the_email_names_it(box, monkeypatch):
    with_rule(monkeypatch)
    assert run_rollup.run(args(), today=FRIDAY) == 0
    folder = box.dir / "kits" / KIT
    assert sorted(p.name for p in folder.iterdir()) == ["draft.kql", "kit.json", "rule.kql", "sheet.md"]
    assert "w3wp.exe" in (folder / "rule.kql").read_text()
    assert "Frequency: Every 24 hours" in (folder / "sheet.md").read_text()
    assert f"hunt-agent/kits/{KIT}/" in box.sent[0][1]
    assert not (box.dir / "last_kit").exists()


def test_a_preview_writes_its_kit_under_state_and_files_nothing(box, monkeypatch):
    with_rule(monkeypatch)
    assert run_rollup.run(args("--no-email"), today=FRIDAY) == 0
    assert not (box.dir / "kits").exists()
    assert (box.dir / "last_kit" / "rule.kql").exists() and (box.dir / "last_kit" / "sheet.md").exists()
    assert "state/last_kit/" in (box.dir / "last_rollup.html").read_text()


def test_a_resend_in_the_same_week_never_overwrites_a_kit(box, monkeypatch):
    with_rule(monkeypatch)
    run_rollup.run(args(), today=FRIDAY)
    (box.dir / "kits" / KIT / "rule.kql").write_text("tuned by hand\n")
    run_rollup.run(args("--force"), today=FRIDAY)
    assert (box.dir / "kits" / KIT / "rule.kql").read_text() == "tuned by hand\n"
    assert (box.dir / "kits" / (KIT + "-2") / "rule.kql").exists()
    assert f"hunt-agent/kits/{KIT}-2/" in box.sent[1][1]


def test_a_kit_that_cannot_be_built_never_costs_the_roll_up(box, monkeypatch):
    from huntagent import kit
    with_rule(monkeypatch)

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(kit, "build", boom)
    assert run_rollup.run(args(), today=FRIDAY) == 0
    assert len(box.sent) == 1 and "Build this next" in box.sent[0][1] and "hunt-agent/kits/" not in box.sent[0][1]
    assert not (box.dir / "kits").exists()


def test_a_roll_up_without_a_nomination_files_no_kit(box, monkeypatch):
    def fail(prompt):
        raise llm.LLMError("timed out")
    monkeypatch.setattr(rollup, "ask", fail)
    assert run_rollup.run(args(), today=FRIDAY) == 0
    assert len(box.sent) == 1 and not (box.dir / "kits").exists()


def test_a_verified_comment_free_copy_is_what_the_email_and_the_kit_carry(box, monkeypatch):
    from huntagent import kit
    commented = ('// what this catches\nDeviceProcessEvents\n| where InitiatingProcessFileName =~ "w3wp.exe"'
                 "\n| project Timestamp, DeviceName, FileName")
    bare = commented.split("\n", 1)[1]
    with_rule(monkeypatch, kql=commented)
    monkeypatch.setattr(kit, "paste_copy", lambda sq, columns, **k: ({"kql": bare, "comments": 1, "proof": "parser"},
                                                                     "comment-free copy (1 comments removed)"))
    assert run_rollup.run(args(), today=FRIDAY) == 0
    _, html, text = box.sent[0]
    assert "what this catches" not in html.split("<pre")[1].split("</pre>")[0]
    assert "Comment-free copy for the wizard" in html and "// what this catches" not in text
    assert (box.dir / "kits" / KIT / "rule.kql").read_text() == bare + "\n"
    assert "// what this catches" in (box.dir / "kits" / KIT / "draft.kql").read_text()


# --- 3.0 detection kit: the tracker. One kit is open at a time, and a one-word reply closes it.

NEXT_FRIDAY, THIRD_FRIDAY = date(2027, 1, 1), date(2027, 1, 8)


def test_a_sent_kit_is_tracked_as_open_and_the_email_says_how_to_close_it(box, monkeypatch):
    with_rule(monkeypatch)
    run_rollup.run(args(), today=FRIDAY)
    kit_row = tracker.open_kit(box.con)
    assert (kit_row["id"], kit_row["week"], kit_row["due"]) == (KIT, "2026-W52", "2027-01-08")
    assert tracker.mail(box.con) == [{"message_id": "<roll1@hunt-agent.invalid>", "kit_id": KIT,
                                      "subject": "Hunt Roll-up — week of Dec 21", "sent": "2026-12-25"}]
    html, text = box.sent[0][1], box.sent[0][2]
    for needle in ("reply to this email with one word", "built", "dropped", "later", "Jan 08"):
        assert needle in html, needle
    assert "Reply to this email with one word: built, dropped or later" in text


def test_while_a_kit_is_open_the_next_roll_up_nominates_nothing_new(box, monkeypatch):
    with_rule(monkeypatch)
    run_rollup.run(args(), today=FRIDAY)

    def never(*a, **k):
        raise AssertionError("a held nomination is not repaired, planted or filed")
    monkeypatch.setattr(rollup, "plant_nomination", never)
    monkeypatch.setattr(rollup, "repair_nomination", never)
    assert run_rollup.run(args(), today=NEXT_FRIDAY) == 0
    subject, html, text = box.sent[1]
    assert "Build this next" not in html
    assert "Still open" in html and "day 7 of 14" in html
    assert "Next in line" in html and "IIS worker process spawning a shell" in html
    assert "Still open" in text and "Next in line" in text
    assert sorted(p.name for p in (box.dir / "kits").iterdir()) == [KIT]              # no second kit
    assert [p["week"] for p in state.past_nominations(box.con)] == ["2026-W52"]       # W53 nominated nothing
    assert state.rollup_sent(box.con, "2026-W53")
    assert [m["kit_id"] for m in tracker.mail(box.con)] == [KIT, KIT]                 # a reply to either reaches it


def test_a_reply_frees_the_slot_before_the_roll_up_decides(box, monkeypatch):
    with_rule(monkeypatch)
    run_rollup.run(args(), today=FRIDAY)
    monkeypatch.setattr(replies, "read", lambda con, today, connect=None: [tracker.mark(con, KIT, "built", today)])
    run_rollup.run(args(), today=NEXT_FRIDAY)
    assert "Build this next" in box.sent[1][1] and "Still open" not in box.sent[1][1]
    states = {k["id"]: k["state"] for k in tracker.history(box.con)}
    assert states == {KIT: "built", KIT.replace("W52", "W53"): "open"}
    assert "2026-W52: IIS worker process spawning a shell (built)" in box.prompts[1]


def test_a_kit_with_no_reply_goes_stale_after_fourteen_days_and_the_roll_up_nominates_again(box, monkeypatch):
    with_rule(monkeypatch)
    for day in (FRIDAY, NEXT_FRIDAY, THIRD_FRIDAY):
        run_rollup.run(args(), today=day)
    assert ["Build this next" in s[1] for s in box.sent] == [True, False, True]
    states = {k["id"]: k["state"] for k in tracker.history(box.con)}
    assert states == {KIT: "stale", "2027-W01_iis-worker-process-spawning-a-shell": "open"}
    assert "(never built: it went stale)" in box.prompts[2]
    assert "Kits so far" in box.sent[2][1] and "1 stale" in box.sent[2][1]


def test_a_preview_reads_no_mail_and_changes_no_tracker_state(box, monkeypatch):
    with_rule(monkeypatch)

    def never(*a, **k):
        raise AssertionError("a preview does not read mail")
    monkeypatch.setattr(replies, "read", never)
    run_rollup.run(args("--no-email"), today=FRIDAY)
    assert tracker.history(box.con) == [] and tracker.mail(box.con) == []
    assert "reply to this email with one word" in (box.dir / "last_rollup.html").read_text()


def test_a_preview_shows_the_hold_it_would_send(box, monkeypatch):
    with_rule(monkeypatch)
    run_rollup.run(args(), today=FRIDAY)
    run_rollup.run(args("--no-email"), today=NEXT_FRIDAY)
    assert "Still open" in (box.dir / "last_rollup.html").read_text()
    assert len(tracker.mail(box.con)) == 1 and tracker.open_kit(box.con)["id"] == KIT


def test_a_forced_resend_replaces_the_open_kit_of_its_own_week(box, monkeypatch):
    with_rule(monkeypatch)
    run_rollup.run(args(), today=FRIDAY)
    run_rollup.run(args("--force"), today=FRIDAY)
    assert f"tools/kit.py mark {KIT}-2 built" in (box.dir / "kits" / (KIT + "-2") / "sheet.md").read_text()
    assert "Build this next" in box.sent[1][1]
    assert {k["id"]: k["state"] for k in tracker.history(box.con)} == {KIT: "replaced", KIT + "-2": "open"}


def test_mail_is_read_and_kits_expire_before_a_live_roll_up(box, monkeypatch):
    with_rule(monkeypatch)
    seen = []
    monkeypatch.setattr(replies, "read", lambda con, today, connect=None: seen.append(today) or [])
    run_rollup.run(args(), today=FRIDAY)
    assert seen == [FRIDAY]
