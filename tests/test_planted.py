from datetime import datetime, timezone

from huntagent import llm, planted

NOW = datetime(2026, 12, 24, 15, 0, tzinfo=timezone.utc)
COLS = {
    "DeviceProcessEvents": {"Timestamp": "datetime", "DeviceId": "string", "DeviceName": "string", "ActionType": "string",
                            "FileName": "string", "ProcessCommandLine": "string", "ProcessId": "long",
                            "AdditionalFields": "dynamic"},
    "DeviceNetworkEvents": {"Timestamp": "datetime", "DeviceId": "string", "DeviceName": "string", "RemoteUrl": "string",
                            "RemotePort": "int"},
    "DeviceTvmSoftwareInventory": {"DeviceId": "string", "SoftwareName": "string"},
    "UrlClickEvents": {"Timestamp": "datetime", "ActionType": "string", "Url": "string"},
}
ACTS = {"DeviceProcessEvents": ["OpenProcess", "ProcessCreated"], "UrlClickEvents": ["ClickAllowed"]}
KQL = '''let lookback = 7d;
let owaHosts = dynamic(["owa.contoso.com", "mail.contoso.com"]);   // your on-prem OWA FQDNs
let minFailures = 25;
let children = DeviceProcessEvents
    | where Timestamp > ago(lookback)
    | where FileName =~ "SECRET_PIPELINE_MARKER.exe";
children
| join kind=inner (DeviceNetworkEvents | where RemoteUrl in~ (owaHosts)) on DeviceId
| summarize n = count() by DeviceId
| where n > minFailures'''
HUNT = {"rank": 1, "title": "OWA sessions spawning shells", "hypothesis": "An attacker with an OWA zero-day runs commands.",
        "attack": [{"id": "T1190", "name": "Exploit Public-Facing Application"}], "tables": ["DeviceProcessEvents"],
        "look_for": ["w3wp.exe starting cmd.exe"], "false_positives": ["Exchange health probes"],
        "iocs": [{"type": "domain", "value": "bad.example.net", "context": "C2"}],
        "starter_query": {"kql": KQL, "why_this_query": "WHY_MARKER", "logic": ["LOGIC_MARKER"], "tuning": ["TUNING_MARKER"],
                          "check": "engine", "rejected": False, "warnings": []}}


# --- the settings: the only part of the query the row writer is shown

def test_settings_are_the_lets_that_hold_plain_values_with_their_comments():
    assert planted.settings(KQL, COLS) == [
        "let lookback = 7d;",
        'let owaHosts = dynamic(["owa.contoso.com", "mail.contoso.com"]);   // your on-prem OWA FQDNs',
        "let minFailures = 25;"]


def test_a_dynamic_list_spread_over_lines_is_one_setting():
    kql = 'let tools = dynamic([\n    "anydesk.exe",\n    "rustdesk.exe"\n]);\nDeviceProcessEvents | where FileName in~ (tools)'
    assert planted.settings(kql, COLS) == ['let tools = dynamic([\n    "anydesk.exe",\n    "rustdesk.exe"\n]);']


def test_lets_that_hold_a_query_a_function_or_another_name_are_not_settings():
    kql = '''let procs = DeviceProcessEvents | where FileName == "x.exe";
let short = (s: string) { substring(s, 0, 8) };
let alias = procs;
let first = toscalar(DeviceNetworkEvents | summarize min(Timestamp));
let window = 1h;
procs | take 1'''
    assert planted.settings(kql, COLS) == ["let window = 1h;"]


def test_a_very_long_setting_is_cut_and_only_the_first_twenty_are_kept():
    kql = 'let big = dynamic(["' + '", "'.join(f"host{i}.example" for i in range(400)) + '"]);\n'
    kql += "".join(f"let n{i} = {i};\n" for i in range(30)) + "DeviceProcessEvents | take 1"
    found = planted.settings(kql, COLS)
    assert len(found) == planted.MAX_SETTINGS and len(found[0]) <= planted.MAX_SETTING_CHARS and found[0].endswith("…")


# --- the prompt

def test_the_prompt_carries_the_hunt_the_settings_the_columns_and_the_documented_action_types():
    p = planted.build_prompt(HUNT, COLS, ACTS)
    assert "Title: OWA sessions spawning shells" in p and "T1190 Exploit Public-Facing Application" in p
    assert "- w3wp.exe starting cmd.exe" in p and "- Exchange health probes" in p and "bad.example.net" in p
    block = p[p.index("<query_settings>"):p.index("</query_settings>")]
    assert "let lookback = 7d;" in block and "owa.contoso.com" in block and "let minFailures = 25;" in block
    assert "DeviceProcessEvents: Timestamp (datetime), DeviceId" in p
    assert "<action_types>\nDeviceProcessEvents: OpenProcess, ProcessCreated\n</action_types>" in p


def test_the_prompt_never_carries_the_query_s_logic_or_the_card_s_account_of_it():
    p = planted.build_prompt(HUNT, COLS, ACTS)
    for leak in ("SECRET_PIPELINE_MARKER", "summarize", "WHY_MARKER", "LOGIC_MARKER", "TUNING_MARKER"):
        assert leak not in p


def test_the_prompt_offers_every_table_the_query_reads_and_not_the_others():
    p = planted.build_prompt(HUNT, COLS, ACTS)
    cols = p[p.index("<table_columns>"):p.index("</table_columns>")]
    assert "DeviceNetworkEvents: " in cols                # joined by the query, missing from the card's tables
    assert "UrlClickEvents" not in p


def test_a_query_without_settings_and_tables_without_a_list_say_so():
    hunt = dict(HUNT, tables=["DeviceNetworkEvents"],
                starter_query={"kql": "DeviceNetworkEvents | where RemotePort == 4444"})
    p = planted.build_prompt(hunt, COLS, ACTS)
    assert "<query_settings>\n(none)\n</query_settings>" in p
    assert "<action_types>\n(none of these tables has a published list)\n</action_types>" in p


# --- from what the writer returns to rows

def scenario(*rows, shared=None, story="A story."):
    return {"story": story, "shared": shared or {}, "rows": list(rows)}


def row(table, minutes_ago, repeat=None, **values):
    out = {"table": table, "minutes_ago": minutes_ago, "values": values}
    if repeat is not None:
        out["repeat"] = repeat
    return out


def test_a_row_gets_its_timestamp_from_minutes_ago_and_the_shared_values_its_table_has():
    rows, notes = planted.expand(scenario(row("DeviceProcessEvents", 90, FileName="cmd.exe"),
                                          row("UrlClickEvents", 30, Url="https://a.example/x"),
                                          shared={"DeviceId": "d1", "DeviceName": "ws-01"}), COLS, NOW)
    assert rows == {"DeviceProcessEvents": [{"DeviceId": "d1", "DeviceName": "ws-01", "FileName": "cmd.exe",
                                             "Timestamp": "2026-12-24T13:30:00Z"}],
                    "UrlClickEvents": [{"Url": "https://a.example/x", "Timestamp": "2026-12-24T14:30:00Z"}]}
    assert notes == []


def test_a_row_s_own_value_wins_over_the_shared_one_and_a_written_timestamp_is_ignored():
    rows, _ = planted.expand(scenario(row("DeviceProcessEvents", 5, DeviceName="other", Timestamp="1999-01-01"),
                                      shared={"DeviceName": "ws-01"}), COLS, NOW)
    assert rows["DeviceProcessEvents"] == [{"DeviceName": "other", "Timestamp": "2026-12-24T14:55:00Z"}]


def test_repeat_writes_the_row_a_minute_apart_and_numbers_it():
    rows, _ = planted.expand(scenario(row("DeviceNetworkEvents", 10, repeat=3, RemoteUrl="h{n}.example", RemotePort="443")),
                             COLS, NOW)
    assert [(r["RemoteUrl"], r["Timestamp"]) for r in rows["DeviceNetworkEvents"]] == [
        ("h1.example", "2026-12-24T14:50:00Z"), ("h2.example", "2026-12-24T14:49:00Z"),
        ("h3.example", "2026-12-24T14:48:00Z")]


def test_repeat_and_the_total_are_capped_and_the_cut_is_noted():
    rows, notes = planted.expand(scenario(row("DeviceNetworkEvents", 10, repeat=5000, RemotePort="1")), COLS, NOW)
    assert len(rows["DeviceNetworkEvents"]) == planted.MAX_REPEAT
    many = scenario(*[row("DeviceNetworkEvents", i, repeat=planted.MAX_REPEAT, RemotePort="1") for i in range(40)])
    rows, notes = planted.expand(many, COLS, NOW)
    assert len(rows["DeviceNetworkEvents"]) == planted.MAX_ROWS and any("rows kept" in n for n in notes)


def test_json_text_in_a_dynamic_column_becomes_json_and_bad_json_stays_text():
    rows, _ = planted.expand(scenario(row("DeviceProcessEvents", 1, AdditionalFields='{"TaskName": "x"}'),
                                      row("DeviceProcessEvents", 2, AdditionalFields="not json")), COLS, NOW)
    assert [r["AdditionalFields"] for r in rows["DeviceProcessEvents"]] == [{"TaskName": "x"}, "not json"]


def test_unknown_tables_and_columns_are_dropped_and_noted_once():
    rows, notes = planted.expand(scenario(row("SigninLogs", 1, UserPrincipalName="a@b.example"),
                                          row("DeviceProcessEvents", 1, Nope="1", FileName="a.exe"),
                                          row("DeviceProcessEvents", 2, Nope="2", FileName="b.exe")), COLS, NOW)
    assert list(rows) == ["DeviceProcessEvents"] and all("Nope" not in r for r in rows["DeviceProcessEvents"])
    assert notes == ["DeviceProcessEvents has no column Nope", "no table SigninLogs"]


def test_a_table_without_a_timestamp_column_gets_none():
    rows, _ = planted.expand(scenario(row("DeviceTvmSoftwareInventory", 5, SoftwareName="7-zip")), COLS, NOW)
    assert rows["DeviceTvmSoftwareInventory"] == [{"SoftwareName": "7-zip"}]


def test_junk_from_the_writer_is_skipped_not_raised():
    rows, notes = planted.expand({"story": "s", "rows": [None, {"table": "DeviceProcessEvents"}, "x",
                                                         {"table": "DeviceProcessEvents", "minutes_ago": "soon",
                                                          "values": {"FileName": 7}}]}, COLS, NOW)
    assert rows == {"DeviceProcessEvents": [{"Timestamp": "2026-12-24T15:00:00Z"},
                                            {"FileName": "7", "Timestamp": "2026-12-24T15:00:00Z"}]}
    assert planted.expand(None, COLS, NOW) == ({}, [])


# --- the test itself: write, plant, run, say what happened

WRITTEN = {"attack": scenario(row("DeviceProcessEvents", 20, FileName="cmd.exe"), shared={"DeviceId": "d1"},
                              story="On ws-01, w3wp.exe started cmd.exe."),
           "benign": scenario(row("DeviceProcessEvents", 20, FileName="csc.exe"), shared={"DeviceId": "d2"},
                              story="On web-02, w3wp.exe compiled a page.")}


class Engine:
    """Stands in for kusto.run_on: answers from a list, records what it was given."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, kql, rows):
        self.calls.append((kql, rows))
        return self.answers.pop(0)


def hits(n):
    return {"error": None, "matched": n}


def run(engine, written=WRITTEN, hunt=HUNT, write=None):
    return planted.test(hunt, COLS, ACTS, haystack="", now=NOW, run_on=engine,
                        write=write or (lambda prompt: (written, {"seconds": 61.5})))


def test_matching_the_attack_and_not_the_lookalike_is_the_clean_result():
    engine = Engine(hits(2), hits(0))
    result, note = run(engine)
    assert result["verdict"] == "matched"
    assert result["attack"] == {"story": "On ws-01, w3wp.exe started cmd.exe.", "rows": 1, "matched": 2}
    assert result["benign"] == {"story": "On web-02, w3wp.exe compiled a page.", "rows": 1, "matched": 0}
    assert [kql for kql, _ in engine.calls] == [KQL, KQL]
    assert engine.calls[0][1]["DeviceProcessEvents"][0]["FileName"] == "cmd.exe"
    assert engine.calls[1][1]["DeviceProcessEvents"][0]["FileName"] == "csc.exe"
    assert "matched" in note and "61.5" in note


def test_matching_both_and_missing_the_attack_have_their_own_verdicts():
    assert run(Engine(hits(1), hits(3)))[0]["verdict"] == "matched_both"
    missed, _ = run(Engine(hits(0), hits(0)))
    assert missed["verdict"] == "missed" and missed["attack"]["matched"] == 0


def test_the_rows_are_kept_as_written_for_later_use():
    result, _ = run(Engine(hits(1), hits(0)))
    assert result["scenarios"] == {"attack": WRITTEN["attack"], "benign": WRITTEN["benign"]}
    assert result["tested"] == "2026-12-24"


def test_a_writer_that_fails_leaves_no_result_and_says_why():
    def boom(prompt):
        raise llm.LLMError("timed out after 240s")
    assert run(Engine(), write=boom) == (None, "not tested: the row writer failed (timed out after 240s)")


def test_no_usable_attack_rows_is_not_a_miss():
    written = dict(WRITTEN, attack=scenario(row("SigninLogs", 1, X="1")))
    engine = Engine()
    assert run(engine, written) == (None, "not tested: the writer returned no usable attack rows (no table SigninLogs)")
    assert engine.calls == []


def test_no_engine_or_an_error_with_rows_in_place_is_not_a_miss_either():
    assert run(Engine(None)) == (None, "not tested: no engine to run it on")
    result, note = run(Engine({"error": "could not load rows into DeviceProcessEvents: bad", "matched": None}))
    assert result is None and note == "not tested: could not load rows into DeviceProcessEvents: bad"
    result, note = run(Engine(hits(1), {"error": "Query execution has exceeded the allowed limits", "matched": None}))
    assert result is None and "benign rows" in note


def test_a_lookalike_with_no_usable_rows_still_reports_the_attack():
    written = dict(WRITTEN, benign=scenario(story="Nothing."))
    engine = Engine(hits(1))
    result, _ = run(engine, written)
    assert result["verdict"] == "matched" and result["benign"] is None and len(engine.calls) == 1


def test_indicators_in_a_story_are_removed_before_anyone_reads_it():
    written = {"attack": dict(WRITTEN["attack"], story="On ws-01 the loader called evil-cdn.net and 203.0.113.9."),
               "benign": WRITTEN["benign"]}
    result, _ = run(Engine(hits(1), hits(0)), written)
    assert "evil-cdn.net" not in result["attack"]["story"] and "203.0.113.9" not in result["attack"]["story"]
    assert result["attack"]["story"].startswith("On ws-01 the loader called ")


def test_a_hunt_without_a_query_is_not_tested():
    assert run(Engine(), hunt=dict(HUNT, starter_query={})) == (None, "not tested: no query")


# --- which hunts are tested

def test_only_a_query_that_ran_on_the_engine_is_worth_planting_rows_for():
    assert planted.eligible(HUNT)
    assert not planted.eligible(dict(HUNT, starter_query=dict(HUNT["starter_query"], check="parser")))
    assert not planted.eligible(dict(HUNT, starter_query=dict(HUNT["starter_query"], rejected=True)))
    assert not planted.eligible(dict(HUNT, starter_query={}))


def test_summary_lines_for_people():
    result, _ = run(Engine(hits(2), hits(0)))
    assert planted.summary(result) == ("matched the planted attack (2 result rows from 1 planted row) "
                                       "and returned nothing for the benign lookalike")
    both, _ = run(Engine(hits(1), hits(1)))
    assert planted.summary(both) == ("matched the planted attack (1 result row from 1 planted row) "
                                     "and also the benign lookalike (1 result row)")
    missed, _ = run(Engine(hits(0), hits(0)))
    assert planted.summary(missed) == "did not match the planted attack (0 result rows from 1 planted row)"
    wrong_way, _ = run(Engine(hits(0), hits(4)))
    assert planted.summary(wrong_way) == ("did not match the planted attack (0 result rows from 1 planted row) "
                                          "but did match the benign lookalike (4 result rows)")
    alone, _ = run(Engine(hits(1)), dict(WRITTEN, benign=scenario()))
    assert planted.summary(alone) == "matched the planted attack (1 result row from 1 planted row)"
    assert planted.summary(None) == "" and planted.summary({}) == ""


# --- apply(): what the daily run and the roll-up call. It never raises.

def test_apply_stores_the_result_on_the_query_and_returns_a_log_line():
    hunt = dict(HUNT, starter_query=dict(HUNT["starter_query"]))
    note = planted.apply(hunt, COLS, ACTS, "", now=NOW, run_on=Engine(hits(1), hits(0)),
                         write=lambda prompt: (WRITTEN, {"seconds": 50}))
    assert hunt["starter_query"]["planted"]["verdict"] == "matched" and note.startswith("matched the planted attack")


def test_apply_leaves_a_query_that_did_not_run_on_the_engine_alone():
    hunt = dict(HUNT, starter_query=dict(HUNT["starter_query"], check="parser"))
    called = []
    note = planted.apply(hunt, COLS, ACTS, "", write=lambda prompt: called.append(prompt))
    assert note == "not tested: the query did not run on the engine" and not called
    assert "planted" not in hunt["starter_query"]


def test_apply_survives_anything_going_wrong():
    hunt = dict(HUNT, starter_query=dict(HUNT["starter_query"]))

    def boom(prompt):
        raise RuntimeError("disk full")
    assert planted.apply(hunt, COLS, ACTS, "", write=boom) == "not tested: RuntimeError: disk full"
    assert "planted" not in hunt["starter_query"]


# --- run(): the daily brief tests every hunt whose query ran on the engine (since 2026-12-28; it was the
#     lead hunt alone until an audit found queries that could never match among the other two)

def _three():
    return [dict(HUNT, rank=r, title=f"hunt {r}", starter_query=dict(HUNT["starter_query"])) for r in (2, 1, 3)]


def test_run_tests_every_hunt_and_reports_them_in_rank_order():
    hunts, prompts = _three(), []

    def write(prompt):
        prompts.append(prompt)
        return WRITTEN, {"seconds": 50}
    notes = planted.run(hunts, COLS, ACTS, "", now=NOW, write=write,
                        run_on=Engine(hits(1), hits(0), hits(1), hits(0), hits(1), hits(0)))
    assert len(prompts) == 3 and [n.split(":")[0] for n in notes] == ["#1 hunt 1", "#2 hunt 2", "#3 hunt 3"]
    assert all(": matched" in n for n in notes) and all("planted" in h["starter_query"] for h in hunts)


def test_run_asks_the_row_writer_for_every_hunt_at_the_same_time():
    # three calls of about two minutes each, one after another, would add four minutes to the brief
    import threading
    together = threading.Barrier(3, timeout=5)

    def write(prompt):
        together.wait()             # raises unless all three calls are in flight at once
        return WRITTEN, {"seconds": 50}
    notes = planted.run(_three(), COLS, ACTS, "", now=NOW, write=write,
                        run_on=Engine(hits(1), hits(0), hits(1), hits(0), hits(1), hits(0)))
    assert all(": matched" in n for n in notes), notes


def test_run_plants_one_hunt_s_rows_at_a_time():
    # the engine has one scratch database: two hunts in it at once would test each other's rows
    import threading
    busy, overlaps = threading.Lock(), []

    def run_on(kql, rows):
        if not busy.acquire(blocking=False):
            overlaps.append(kql)
            return hits(0)
        try:
            threading.Event().wait(0.01)
            return hits(1)
        finally:
            busy.release()
    notes = planted.run(_three(), COLS, ACTS, "", now=NOW, write=lambda p: (WRITTEN, {"seconds": 1}), run_on=run_on)
    assert not overlaps and len(notes) == 3


def test_a_hunt_whose_query_did_not_run_is_not_sent_to_the_writer_and_the_others_still_are():
    hunts, prompts = _three(), []
    hunts[0]["starter_query"]["check"] = "parser"           # rank 2 stopped at the parser

    def write(prompt):
        prompts.append(prompt)
        return WRITTEN, {"seconds": 50}
    notes = planted.run(hunts, COLS, ACTS, "", now=NOW, write=write, run_on=Engine(hits(1), hits(0), hits(1), hits(0)))
    assert len(prompts) == 2 and notes[1] == "#2 hunt 2: not tested: the query did not run on the engine"
    assert "planted" not in hunts[0]["starter_query"] and "planted" in hunts[1]["starter_query"]


def test_one_failed_writer_call_costs_only_its_own_hunt():
    from huntagent import llm
    hunts = _three()

    def write(prompt):
        if "hunt 3" in prompt:
            raise llm.LLMError("timed out after 300s")
        return WRITTEN, {"seconds": 50}
    notes = planted.run(hunts, COLS, ACTS, "", now=NOW, write=write, run_on=Engine(hits(1), hits(0), hits(1), hits(0)))
    assert notes[2] == "#3 hunt 3: not tested: the row writer failed (timed out after 300s)"
    assert ": matched" in notes[0] and ": matched" in notes[1]


def test_run_does_nothing_without_hunts_and_steps_aside_when_the_run_is_late():
    assert planted.run([], COLS, ACTS, "") == []
    called = []
    notes = planted.run(_three(), COLS, ACTS, "", elapsed_s=planted.LATE_S + 1, write=lambda p: called.append(p))
    assert notes == [f"#{r} hunt {r}: not tested: the run was already 30 minutes in" for r in (1, 2, 3)] and not called

