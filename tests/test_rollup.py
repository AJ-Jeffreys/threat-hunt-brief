from datetime import date

from huntagent import rollup

TABLES = {"DeviceProcessEvents", "DeviceNetworkEvents"}
COLS = {"DeviceProcessEvents": ["Timestamp", "DeviceName", "FileName", "InitiatingProcessFileName", "ProcessCommandLine"]}
PACK = [{"id": "01", "name": "Office to Script Encoded Command", "techniques": ["T1059.001", "T1204.002", "T1218"],
         "tactic": "Execution"},
        {"id": "04", "name": "LSASS Memory Access", "techniques": ["T1003.001"], "tactic": "Credential Access"}]


def hunt(day, rank, title, attack, lane="Endpoint (MDE)", kql="DeviceProcessEvents\n| take 1"):
    return {"run_date": day, "rank": rank, "title": title, "lane": lane, "priority": "high",
            "hypothesis": f"If {title} is active we would see it.",
            "attack": [{"id": a, "name": f"name of {a}"} for a in attack], "tables": ["DeviceProcessEvents"],
            "coverage": {"status": "gap", "note": "nothing covers it"}, "is_follow_up": False,
            "starter_query": {"kql": kql, "why_this_query": "w", "logic": [], "tuning": []}}


HUNTS = [hunt("2026-12-07", 1, "IIS worker spawning shells", ["T1190", "T1505.003"]),
         hunt("2026-12-17", 1, "NemesIIS on IIS", ["T1190", "T1059.001"]),
         hunt("2026-12-17", 2, "Device-code phish", ["T1566.002", "T1528"], lane="Identity (Entra ID / MDI)"),
         hunt("2026-12-22", 2, "Agentic IIS web shell", ["T1190", "T1505.003"]),
         hunt("2026-12-23", 1, "LSASS dump via comsvcs", ["T1003"])]
MONDAY = date(2026, 12, 21)


def test_week_id_follows_the_iso_calendar():
    assert rollup.week_id(date(2026, 12, 25)) == "2026-W52" and rollup.week_start(date(2026, 12, 25)) == MONDAY
    assert rollup.week_id(date(2027, 1, 1)) == "2026-W53"      # ISO year, not calendar year


def test_label_gives_each_hunt_a_citable_id_without_touching_the_input():
    assert [h["hid"] for h in rollup.label(HUNTS)] == ["H1", "H2", "H3", "H4", "H5"]
    assert "hid" not in HUNTS[0]


def test_technique_stats_count_distinct_days_and_mark_hunt_pack_coverage():
    rows = rollup.technique_stats(HUNTS, PACK)
    by = {r["id"]: r for r in rows}
    assert rows[0]["id"] == "T1190" and by["T1190"] == {"id": "T1190", "name": "name of T1190", "hunts": 3,
                                                      "days": 3, "pack": False}
    assert by["T1059.001"]["pack"] is True          # the Hunt Pack lists it
    assert by["T1003"]["pack"] is True              # parent of a covered sub-technique
    assert by["T1505.003"]["pack"] is False


def test_sub_technique_of_a_covered_parent_counts_as_covered():
    rows = rollup.technique_stats([hunt("2026-12-01", 1, "x", ["T1218.011"])], PACK)
    assert rows[0]["pack"] is True


def test_stats_split_this_week_from_the_window():
    s = rollup.stats(rollup.label(HUNTS), MONDAY, PACK)
    assert (s["n_hunts"], s["n_days"], s["first"], s["last"]) == (5, 4, "2026-12-07", "2026-12-23")
    assert [h["hid"] for h in s["this_week"]] == ["H4", "H5"]
    assert s["lanes"] == {"Endpoint (MDE)": 4, "Identity (Entra ID / MDI)": 1}
    assert s["techniques"][0]["id"] == "T1190"


def test_prompt_carries_hunts_queries_pack_recurrence_and_past_nominations():
    hs = rollup.label(HUNTS)
    p = rollup.build_prompt("2026-12-25", hs, MONDAY, PACK, [{"week": "2026-W51", "name": "Rogue RMM install"}],
                            {"Endpoint (MDE)": ["DeviceProcessEvents"]}, {"CloudAppEvents"})
    for needle in ("[H1] 2026-12-07 #1", "[H5] 2026-12-23 #1", "IIS worker spawning shells",
                   "DeviceProcessEvents\n| take 1", "#01 Office to Script Encoded Command",
                   "2026-W51: Rogue RMM install", "T1190 name of T1190: 3 hunts on 3 days", "CloudAppEvents",
                   "2026-12-21"):
        assert needle in p, needle


def result():
    return {"summary": "IIS keeps coming back.",
            "themes": [{"name": "IIS post-exploitation", "hunt_ids": ["H1", "H2", "H4", "H99"],
                        "attack_ids": ["T1190", "bogus"], "why_recurring": "three campaigns", "pack_coverage": "gap"},
                       {"name": "Made up", "hunt_ids": ["H77"], "attack_ids": [], "why_recurring": "w",
                        "pack_coverage": "gap"}],
            "nomination": {"name": "IIS worker process spawning a shell", "theme": "IIS post-exploitation",
                           "severity": "high", "rationale": "Seen on three separate days.",
                           "attack": [{"id": "T1505.003", "name": "Web Shell"}, {"id": "nope", "name": "x"}],
                           "tables": ["DeviceProcessEvents", "SigninLogs"], "source_hunt_ids": ["H1", "H4", "H50"],
                           "starter_query": {"kql": 'DeviceProcessEvents\n| where InitiatingProcessFileName =~ "w3wp.exe"'
                                                    "\n| project Timestamp, DeviceName, FileName",
                                             "why_this_query": "w", "logic": ["l"], "tuning": ["t"]},
                           "false_positives": ["app pools that shell out"],
                           "validation_steps": ["Run over 30 days and count hits per server"]},
            "runners_up": [{"name": "Device-code sign-ins", "hunt_ids": ["H3"], "reason": "one day only"},
                           {"name": "Ghost", "hunt_ids": ["H88"], "reason": "r"}]}


def test_check_drops_citations_that_do_not_exist():
    r, issues = rollup.check(result(), rollup.label(HUNTS), TABLES, COLS)
    assert [t["name"] for t in r["themes"]] == ["IIS post-exploitation"]
    assert r["themes"][0]["hunt_ids"] == ["H1", "H2", "H4"] and r["themes"][0]["attack_ids"] == ["T1190"]
    n = r["nomination"]
    assert n["source_hunt_ids"] == ["H1", "H4"] and [a["id"] for a in n["attack"]] == ["T1505.003"]
    assert n["tables"] == ["DeviceProcessEvents"] and n["unknown_tables"] == ["SigninLogs"]
    assert [x["name"] for x in r["runners_up"]] == ["Device-code sign-ins"]
    assert n["starter_query"]["warnings"] == [] and issues


def test_check_lints_the_merged_query_and_removes_indicators_no_hunt_contained():
    res = result()
    res["nomination"]["starter_query"]["kql"] = 'SigninLogs\n| where IPAddress == "198.51.100.9"'
    r, issues = rollup.check(res, rollup.label(HUNTS), TABLES, COLS)
    q = r["nomination"]["starter_query"]
    assert "198.51.100.9" not in q["kql"] and any("SigninLogs" in w for w in q["warnings"])
    assert any("198.51.100.9" in i for i in issues)


def test_indicator_that_a_source_hunt_contained_is_allowed_through():
    hs = rollup.label(HUNTS + [hunt("2026-12-23", 2, "c2 beacon", ["T1071"],
                                    kql='DeviceNetworkEvents | where RemoteIP == "198.51.100.9"')])
    res = result()
    res["nomination"]["starter_query"]["kql"] = 'DeviceProcessEvents\n| where ProcessCommandLine has "198.51.100.9"'
    r, _ = rollup.check(res, hs, TABLES, COLS)
    assert "198.51.100.9" in r["nomination"]["starter_query"]["kql"]


def test_nomination_that_cites_no_real_hunt_is_marked_unsupported():
    res = result()
    res["nomination"]["source_hunt_ids"] = ["H50", "H51"]
    r, issues = rollup.check(res, rollup.label(HUNTS), TABLES, COLS)
    assert r["nomination"]["source_hunt_ids"] == [] and r["nomination"]["unsupported"] is True
    r2, _ = rollup.check(result(), rollup.label(HUNTS), TABLES, COLS)
    assert r2["nomination"]["unsupported"] is False


# --- which week a run is for

def test_friday_and_weekend_runs_are_for_the_current_week():
    for d in (date(2026, 12, 25), date(2026, 12, 26), date(2026, 12, 27)):
        assert rollup.target_monday(d) == date(2026, 12, 21)


def test_a_late_run_after_an_outage_is_for_the_week_it_missed():
    # the server was off on Friday: the timer fires at the next boot, Mon-Thu of the following week
    for d in (date(2026, 12, 28), date(2026, 12, 31)):
        assert rollup.target_monday(d) == date(2026, 12, 21)
    assert rollup.target_monday(date(2026, 12, 23), this_week=True) == date(2026, 12, 21)
    assert rollup.target_monday(date(2026, 12, 23)) == date(2026, 12, 14)


def test_window_is_four_calendar_weeks_ending_with_the_target_week():
    assert rollup.window(date(2026, 12, 21)) == ("2026-11-30", "2026-12-27")


def test_sources_are_the_slim_records_the_ledger_keeps():
    hs = rollup.label(HUNTS)
    assert rollup.sources(["H4", "H1", "H99"], hs) == [
        {"hid": "H4", "run_date": "2026-12-22", "rank": 2, "title": "Agentic IIS web shell"},
        {"hid": "H1", "run_date": "2026-12-07", "rank": 1, "title": "IIS worker spawning shells"}]


# --- the merged query gets the same one-shot repair as a daily starter query

def test_flagged_merged_query_is_repaired_once():
    res = result()
    res["nomination"]["starter_query"]["kql"] = "DeviceProcessEvents\n| project Timestamp, DeviceName, NotAColumn"
    hs = rollup.label(HUNTS)
    r, _ = rollup.check(res, hs, TABLES, COLS)
    assert r["nomination"]["starter_query"]["warnings"]
    seen = []

    def ask(prompt):
        seen.append(prompt)
        return [{"rank": 1, "change_note": "NotAColumn is not a column; used FileName.",
                 "starter_query": {"kql": "DeviceProcessEvents\n| project Timestamp, DeviceName, FileName",
                                   "why_this_query": "w", "logic": [], "tuning": []}}], {}
    notes = rollup.repair_nomination(r["nomination"], hs, TABLES, COLS, ask=ask)
    sq = r["nomination"]["starter_query"]
    assert "NotAColumn" in seen[0] and notes and sq["warnings"] == [] and "FileName" in sq["kql"]
    assert sq["repaired"]["note"].startswith("NotAColumn")


def test_clean_merged_query_makes_no_repair_call():
    hs = rollup.label(HUNTS)
    r, _ = rollup.check(result(), hs, TABLES, COLS)

    def ask(prompt):
        raise AssertionError("no call expected")
    assert rollup.repair_nomination(r["nomination"], hs, TABLES, COLS, ask=ask) == []


# --- review 2026-12-23: the roll-up gate

def test_value_the_daily_gate_rejected_is_not_grounded_by_its_own_rejection_note():
    h = hunt("2026-12-23", 2, "edge device exploit", ["T1190"])
    h["_grounding"] = ["redacted ungrounded cve in text: CVE-2025-53770",
                       "redacted ungrounded ipv4 in query: 45.9.148.3"]
    h["iocs"] = [{"type": "sha256", "value": "b" * 64, "context": "on the daily card, never shown to the roll-up"}]
    res = result()
    res["nomination"]["rationale"] = "Driven by CVE-2025-53770 from 45.9.148.3, payload " + "b" * 64 + "."
    r, issues = rollup.check(res, rollup.label(HUNTS + [h]), TABLES, COLS)
    for invented in ("CVE-2025-53770", "45.9.148.3", "b" * 64):
        assert invented not in r["nomination"]["rationale"], invented
    assert sum("redacted" in i for i in issues) == 3


def test_prose_outside_the_nomination_is_checked_too():
    res = result()
    res["summary"] = "Everything traces back to 45.9.148.3."
    res["themes"][0]["why_recurring"] = "driven by CVE-2026-99999 exploitation"
    res["runners_up"][0]["name"] = "Device-code sign-ins (CVE-2026-99999)"
    res["runners_up"][0]["reason"] = "one day only, seen from 45.9.148.3"
    r, issues = rollup.check(res, rollup.label(HUNTS), TABLES, COLS)
    shown = " ".join([r["summary"], r["themes"][0]["why_recurring"], r["runners_up"][0]["name"],
                      r["runners_up"][0]["reason"]])
    assert "45.9.148.3" not in shown and "CVE-2026-99999" not in shown
    assert sum("redacted" in i for i in issues) == 4


# --- 3.0 detection kit: the nomination carries rule settings, and the query is checked as a rule

from huntagent import kqlparse

RULE = {"frequency": "24h", "tactic": "Persistence", "techniques": ["T1505.003", "T9999.001", "nope"],
        "alert_title": "Shell from {{DeviceName}}", "alert_description": "A server process started a shell.",
        "recommended_actions": ["Isolate the device.", "Check 203.0.113.50 in the proxy logs."]}
READY = ('DeviceProcessEvents\n| where InitiatingProcessFileName =~ "w3wp.exe"'
         "\n| project Timestamp, ReportId, DeviceId, DeviceName, FileName")
NOT_READY = READY.replace("ReportId, ", "")


def with_rule(kql=READY):
    res = result()
    res["nomination"]["rule"] = dict(RULE)
    res["nomination"]["starter_query"]["kql"] = kql
    return res


def as_rule_parser(monkeypatch):
    """Stands in for the parser: a query returns the columns its last line names."""
    def check(kql, columns):
        cols = [c.strip() for c in kql.splitlines()[-1].replace("| project", "").split(",")]
        return {"errors": [], "columns": cols, "tables": ["DeviceProcessEvents"], "literals": [],
                "operators": ["where", "project"], "windows": [], "comments": 0, "bare": kql}
    monkeypatch.setattr(kqlparse, "check", check)


def test_check_scrubs_the_rule_text_and_keeps_only_techniques_the_nomination_lists():
    r, issues = rollup.check(with_rule(), rollup.label(HUNTS), TABLES, COLS)
    rule = r["nomination"]["rule"]
    assert rule["techniques"] == ["T1505.003"]
    assert "203.0.113.50" not in " ".join(rule["recommended_actions"]) and any("203.0.113.50" in i for i in issues)
    assert rule["alert_title"] == "Shell from {{DeviceName}}"


def test_check_attaches_the_readiness_verdict(monkeypatch):
    as_rule_parser(monkeypatch)
    r, _ = rollup.check(with_rule(NOT_READY), rollup.label(HUNTS), TABLES, COLS)
    verdict = r["nomination"]["readiness"]
    assert verdict["checked"] and not verdict["ready"]
    assert [i["key"] for i in verdict["items"] if i["ok"] is False] == ["reportid"]


def test_without_the_parser_readiness_is_not_claimed():
    r, _ = rollup.check(with_rule(), rollup.label(HUNTS), TABLES, COLS)
    assert r["nomination"]["readiness"]["checked"] is False


def test_a_nomination_without_rule_settings_still_checks():
    r, _ = rollup.check(result(), rollup.label(HUNTS), TABLES, COLS)
    assert r["nomination"]["readiness"]["checked"] is False and "rule" not in r["nomination"]


def test_a_valid_query_that_is_not_rule_ready_goes_to_the_repair_pass(monkeypatch):
    as_rule_parser(monkeypatch)
    hs = rollup.label(HUNTS)
    r, _ = rollup.check(with_rule(NOT_READY), hs, TABLES, COLS)
    nom = r["nomination"]
    assert nom["starter_query"]["warnings"] == []          # nothing wrong with it as a query
    seen = []

    def ask(prompt):
        seen.append(prompt)
        return [{"rank": 1, "change_note": "Added ReportId to the output.",
                 "starter_query": {"kql": READY, "why_this_query": "w", "logic": [], "tuning": []}}], {}
    notes = rollup.repair_nomination(nom, hs, TABLES, COLS, ask=ask)
    assert "- rule readiness: does not return ReportId" in seen[0]
    assert nom["starter_query"]["kql"] == READY and "repaired" in notes[0]
    assert nom["starter_query"]["repaired"]["fixed"] == ["rule readiness: does not return ReportId"]
    assert nom["starter_query"]["warnings"] == [] and nom["readiness"]["ready"]


def test_a_repair_that_leaves_the_readiness_problem_is_refused_and_the_query_keeps_its_own_warnings(monkeypatch):
    as_rule_parser(monkeypatch)
    hs = rollup.label(HUNTS)
    r, _ = rollup.check(with_rule(NOT_READY), hs, TABLES, COLS)
    nom = r["nomination"]

    def ask(prompt):
        return [{"rank": 1, "change_note": "Reordered.",
                 "starter_query": {"kql": NOT_READY.replace("DeviceId, DeviceName", "DeviceName, DeviceId"),
                                   "why_this_query": "w", "logic": [], "tuning": []}}], {}
    notes = rollup.repair_nomination(nom, hs, TABLES, COLS, ask=ask)
    assert "original kept" in notes[0] and nom["starter_query"]["kql"] == NOT_READY
    assert nom["starter_query"]["warnings"] == [] and "repaired" not in nom["starter_query"]
    assert not nom["readiness"]["ready"]


def test_a_rule_ready_query_makes_no_repair_call(monkeypatch):
    as_rule_parser(monkeypatch)
    hs = rollup.label(HUNTS)
    r, _ = rollup.check(with_rule(), hs, TABLES, COLS)

    def ask(prompt):
        raise AssertionError("no call expected")
    assert rollup.repair_nomination(r["nomination"], hs, TABLES, COLS, ask=ask) == []
    assert r["nomination"]["readiness"]["ready"]


def test_the_prompt_says_what_became_of_each_earlier_nomination():
    past = [{"week": "2026-W51", "name": "Rogue RMM install"}, {"week": "2026-W50", "name": "LSASS dump"},
            {"week": "2026-W49", "name": "OAuth consent"}, {"week": "2026-W48", "name": "From before the tracker"}]
    p = rollup.build_prompt("2026-12-25", rollup.label(HUNTS), MONDAY, PACK, past, {"Endpoint (MDE)": ["DeviceProcessEvents"]},
                            set(), fates={"2026-W51": "built", "2026-W50": "stale", "2026-W49": "dropped"})
    assert "- 2026-W51: Rogue RMM install (built)" in p
    assert "- 2026-W50: LSASS dump (never built: it went stale)" in p
    assert "- 2026-W49: OAuth consent (dropped by the analyst)" in p
    assert "- 2026-W48: From before the tracker\n" in p


def test_a_held_roll_up_keeps_the_themes_and_demotes_the_nomination():
    r, _ = rollup.check(with_rule(), rollup.label(HUNTS), TABLES, COLS)
    kit_row = {"id": "2026-W51_x", "name": "X", "week": "2026-W51", "created": "2026-12-18", "due": "2027-01-01"}
    held = rollup.hold(r, kit_row, date(2026, 12, 25))
    assert held["nomination"] is None and held["themes"] == r["themes"]
    assert held["held"]["kit"] == kit_row and held["held"]["day"] == 7
    assert held["held"]["next"] == {"name": "IIS worker process spawning a shell", "severity": "high",
                                    "theme": "IIS post-exploitation", "rationale": "Seen on three separate days.",
                                    "source_hunt_ids": ["H1", "H4"]}


# --- the logic audit of 2026-12-28: the nominated rule is read by the same second reader as a daily hunt

def _rule_review(kql, **over):
    out = {"rank": 1, "revised": True, "hypothesis": "ignored", "look_for": [], "follow_up": [],
           "findings": [{"severity": "high", "problem": "The allowlist was by name alone.", "fixed": True, "note": "n"}],
           "blind_spots": ["Renamed shells."], "false_positives": ["app pools that shell out", "deploy tools"],
           "starter_query": {"kql": kql, "why_this_query": "w2", "logic": ["l2"], "tuning": ["t2"]}}
    out.update(over)
    return out


def test_check_scrubs_the_nomination_s_blind_spots():
    res = with_rule()
    res["nomination"]["blind_spots"] = ["Misses traffic to 198.51.100.200."]
    r, issues = rollup.check(res, rollup.label(HUNTS), TABLES, COLS)
    assert "198.51.100.200" not in r["nomination"]["blind_spots"][0] and issues


def test_an_accepted_review_replaces_the_rule_s_query_and_the_parts_of_the_card_that_go_with_it(monkeypatch):
    as_rule_parser(monkeypatch)
    hs = rollup.label(HUNTS)
    nom = rollup.check(with_rule(), hs, TABLES, COLS)[0]["nomination"]
    seen = []
    better = READY.replace('=~ "w3wp.exe"', 'in~ ("w3wp.exe")')

    def ask(prompt):
        seen.append(prompt)
        return [_rule_review(better)], {"seconds": 3}
    notes = rollup.review_nomination(nom, hs, TABLES, COLS, ask=ask)
    assert "custom detection rule" in seen[0] and "ReportId" in seen[0] and nom["rationale"] in seen[0]
    assert nom["starter_query"]["kql"] == better and nom["blind_spots"] == ["Renamed shells."]
    assert len(nom["false_positives"]) == 2 and nom["review"]["revised"] is True and nom["readiness"]["ready"]
    assert nom["rationale"] != "ignored" and notes[0].startswith("#1: revised")


def test_a_review_that_makes_the_rule_less_ready_is_refused(monkeypatch):
    as_rule_parser(monkeypatch)
    hs = rollup.label(HUNTS)
    nom = rollup.check(with_rule(), hs, TABLES, COLS)[0]["nomination"]
    notes = rollup.review_nomination(nom, hs, TABLES, COLS, ask=lambda p: ([_rule_review(NOT_READY)], {}))
    assert nom["starter_query"]["kql"] == READY and "blind_spots" not in nom
    assert nom["review"]["revised"] is False and "detection rule needs" in nom["review"]["refused"]
    assert nom["review"]["findings"][0]["fixed"] is False and any("refused" in n for n in notes)


def test_a_failed_review_call_leaves_the_nomination_alone(monkeypatch):
    from huntagent import llm
    hs = rollup.label(HUNTS)
    nom = rollup.check(with_rule(), hs, TABLES, COLS)[0]["nomination"]

    def ask(prompt):
        raise llm.LLMError("boom")
    notes = rollup.review_nomination(nom, hs, TABLES, COLS, ask=ask)
    assert "review" not in nom and nom["starter_query"]["kql"] == READY and "failed" in notes[0]
