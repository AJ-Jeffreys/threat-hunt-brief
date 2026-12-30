from huntagent import render
from huntagent.sources import SourceResult

REG = {"R1": {"label": "<script>alert(1)</script> blog", "url": "javascript:alert(1)", "kind": "research"},
       "R2": {"label": "ok", "url": "https://good.test/a", "kind": "research"}}
H = {"rank": 1, "title": "<b>x</b>", "lane": "Endpoint (MDE)", "hypothesis": "h <img src=x onerror=1>",
     "why_today": "w", "source_ids": ["R1", "R2"], "attack": [{"id": "T1059.001", "name": "PowerShell"}],
     "tables": ["DeviceProcessEvents"], "unknown_tables": [], "look_for": ["a"], "false_positives": ["b"],
     "iocs": [{"type": "domain", "value": "evil-cdn.net", "context": ""},
              {"type": "url", "value": "https://evil.test/x.hta", "context": ""},
              {"type": "ipv4", "value": "203.0.113.77", "context": ""}],
     "priority": "high", "confidence": "medium", "coverage": {"status": "gap", "note": "none"},
     "is_follow_up": False}


def html():
    return render.email_html("Wed Oct 28", "w", {"landscape": "l", "hypotheses": [H], "also_notable": []},
                             REG, {"OTX": SourceResult("OTX", True, note="1 pulse")}, "footer")


def test_untrusted_text_escaped_and_hrefs_sanitized():
    out = html()
    assert "<script>" not in out and "<img src=x" not in out and "<b>x</b>" not in out
    assert 'href="javascript:' not in out
    assert 'href="https://good.test/a"' in out


def test_iocs_defanged():
    out = html()
    assert "evil-cdn[.]net" in out and "hxxps://evil[.]test/x.hta" in out and "203[.]0[.]113[.]77" in out
    assert "evil-cdn.net" not in out


def test_attack_link():
    assert "attack.mitre.org/techniques/T1059/001/" in html()


def test_defang_leaves_hashes():
    assert render.defang("a" * 64) == "a" * 64


def test_failure_mode_shows_raw_signals():
    res = {"Research RSS": SourceResult("Research RSS", True, [{"x": 1}])}
    out = render.email_html("d", "w", None, REG, res, "f", error="timed out")
    assert "Claude analysis failed" in out and "good.test" in out


def test_defang_is_idempotent_on_already_defanged_values():
    assert render.defang("hxxps://webdocusign[.]viewportal[.]es/x/index.php") == "hxxps://webdocusign[.]viewportal[.]es/x/index.php"
    assert render.defang("relay.bobdthjau[.]com:8041") == "relay[.]bobdthjau[.]com:8041"


def vt_card(vt):
    h = dict(H, iocs=[{"type": "domain", "value": "evil-cdn.net", "context": "", "vt": vt}])
    return render.hypothesis_card(h, REG)


def test_vt_verdict_rendered_with_link_and_dates():
    out = vt_card({"status": "ok", "cached": False, "link": "https://www.virustotal.com/gui/domain/evil-cdn.net",
                   "summary": {"malicious": 12, "suspicious": 1, "total": 94, "label": "<b>lumma</b>",
                               "first_seen": "2026-10-20", "first_seen_label": "registered",
                               "detail": "NameCheap", "reputation": -5, "last_analysis": None, "tags": []}})
    assert "VT 12/94" in out and "registered 2026-10-20" in out
    assert 'href="https://www.virustotal.com/gui/domain/evil-cdn.net"' in out
    assert "<b>lumma</b>" not in out and "&lt;b&gt;lumma" in out


def test_vt_not_found_and_skipped():
    assert "not in VirusTotal" in vt_card({"status": "not_found", "summary": None, "link": "https://www.virustotal.com/gui/x", "cached": False})
    assert "VT skipped" in vt_card({"status": "skipped", "summary": None, "link": "https://www.virustotal.com/gui/x", "cached": False})


def test_vt_link_must_be_virustotal():
    out = vt_card({"status": "ok", "cached": False, "link": "https://evil.test/",
                   "summary": {"malicious": 0, "suspicious": 0, "total": 90, "label": None, "first_seen": None,
                               "first_seen_label": "first seen", "detail": "", "reputation": 0,
                               "last_analysis": None, "tags": []}})
    assert 'href="https://evil.test/"' not in out


SQ = {"kql": "let lookback = 7d;\nDeviceProcessEvents\n| where Timestamp > ago(lookback)\n| where ProcessCommandLine has \"<script>\"\n| summarize n = count() by DeviceName\n| where n < 5",
      "why_this_query": "Isolates <b>mshta</b> spawned by explorer.", "logic": ["Scope to 7 days", "Count per device"],
      "tuning": ["Add admin hosts to allowlist"], "warnings": []}


def test_starter_query_block_escaped_and_explained():
    out = render.hypothesis_card(dict(H, starter_query=SQ), REG)
    assert "<pre" in out and "n &lt; 5" in out and "&lt;script&gt;" in out and "<script>" not in out
    assert "Why this query" in out and "&lt;b&gt;mshta" in out
    assert "<ol" in out and "Count per device" in out and "Add admin hosts" in out
    assert "not executed" in out          # honest label: generated, never run


def test_starter_query_warnings_shown():
    out = render.hypothesis_card(dict(H, starter_query=dict(SQ, warnings=["not Defender Advanced Hunting tables: SigninLogs"])), REG)
    assert "SigninLogs" in out and "⚠" in out


def test_card_without_query_still_renders():
    assert "Hypothesis:" in render.hypothesis_card(H, REG)


def test_auto_corrected_query_says_what_was_fixed_without_a_warning():
    sq = dict(SQ, repaired={"fixed": ["column(s) not in the Microsoft Learn schema for the tables used: ResultType"],
                            "note": "Swapped <ResultType> for ErrorCode."})
    out = render.hypothesis_card(dict(H, starter_query=sq), REG)
    assert "auto-corrected" in out and "&lt;ResultType&gt; for ErrorCode" in out
    assert "⚠" not in out


# --- Friday roll-up email

def _rollup(**kw):
    hunts = [{"hid": "H1", "run_date": "2026-12-22", "rank": 2, "title": "Agentic <b>IIS</b> web shell",
              "lane": "Endpoint (MDE)"},
             {"hid": "H2", "run_date": "2026-12-07", "rank": 1, "title": "IIS worker spawning shells",
              "lane": "Endpoint (MDE)"}]
    stats = {"n_hunts": 2, "n_days": 2, "first": "2026-12-07", "last": "2026-12-22", "this_week": hunts[:1],
             "lanes": {"Endpoint (MDE)": 2},
             "techniques": [{"id": "T1190", "name": "Exploit Public-Facing Application", "hunts": 2, "days": 2,
                             "pack": False},
                            {"id": "T1059.001", "name": "PowerShell", "hunts": 1, "days": 1, "pack": True}]}
    res = {"summary": "IIS keeps <i>coming</i> back.",
           "themes": [{"name": "IIS post-exploitation", "hunt_ids": ["H1", "H2"], "attack_ids": ["T1190"],
                       "why_recurring": "three campaigns", "pack_coverage": "gap"}],
           "nomination": {"name": "IIS worker spawning a <script>shell</script>", "theme": "IIS post-exploitation",
                          "severity": "high", "rationale": "Seen on two days.", "file": "nominations/2026-W52_x.kql",
                          "attack": [{"id": "T1505.003", "name": "Web Shell"}], "tables": ["DeviceProcessEvents"],
                          "unknown_tables": [], "source_hunt_ids": ["H1", "H2"], "starter_query": SQ,
                          "false_positives": ["app pools that shell out"],
                          "validation_steps": ["Run over 30 days"]},
           "runners_up": [{"name": "Device-code sign-ins", "hunt_ids": ["H1"], "reason": "one day only"}]}
    args = dict(week_label="week of Dec 21", stats=stats, result=res, hunts=hunts, footer="footer")
    args.update(kw)
    return render.rollup_html(**args)


def test_rollup_email_leads_with_the_detection_to_build():
    out = _rollup()
    assert out.index("Build this next") < out.index("What keeps recurring") < out.index("This week")
    assert "&lt;script&gt;shell" in out and "<script>" not in out and "&lt;i&gt;coming" in out
    assert "<pre" in out and "not executed" in out                       # the merged query, honestly labelled
    assert "Run over 30 days" in out and "app pools that shell out" in out
    # which hunts it was merged from, with the ids the prose refers to them by
    assert "H2 · 2026-12-07 #1 IIS worker spawning shells" in out
    assert "nominations/2026-W52_x.kql" in out


def test_rollup_email_shows_recurrence_against_the_hunt_pack():
    out = _rollup()
    assert "T1190" in out and "no detection" in out and "T1059.001" in out and "covered" in out
    assert "Device-code sign-ins" in out and "Agentic &lt;b&gt;IIS&lt;/b&gt; web shell" in out
    assert "one day only (H1)" in out                                   # a runner-up names its hunts


def test_rollup_email_without_claude_still_shows_the_numbers():
    out = _rollup(result=None, error="timed out after 900s")
    assert "timed out after 900s" in out and "T1190" in out and "This week" in out
    assert "Build this next" not in out


def test_rollup_email_warns_when_the_nomination_cites_no_hunt():
    out = _rollup()
    assert "cites no hunt" not in out
    res = {"summary": "s", "themes": [], "runners_up": [],
           "nomination": {"name": "n", "severity": "low", "rationale": "r", "attack": [], "tables": [],
                          "source_hunt_ids": [], "unsupported": True, "starter_query": SQ,
                          "false_positives": [], "validation_steps": []}}
    assert "cites no hunt" in _rollup(result=res)



# --- 3.0: the card says which check looked at the query, and claims no more than that

PARSER_ERR = "line 3: The name 'ISP' does not refer to any known column, table, variable or function."


def card(**sq):
    return render.hypothesis_card(dict(H, starter_query=dict(SQ, **sq)), REG)


def test_a_query_the_parser_accepted_says_so_and_still_says_it_was_not_run():
    out = card(check="parser", warnings=[])
    assert "Parsed and schema-checked" in out and "KQL parser" in out
    assert "not executed" in out and "⚠" not in out


def test_parser_errors_are_shown_one_per_line_under_the_parser_s_name():
    out = card(check="parser", warnings=[PARSER_ERR, PARSER_ERR.replace("line 3", "line 7")])
    assert "⚠" in out and "KQL parser" in out and "Static check" not in out
    assert out.count("does not refer to any known column") == 2 and "line 7:" in out
    assert "Parsed and schema-checked" not in out


def test_a_text_lint_result_is_never_presented_as_parsed():
    assert "Parsed and schema-checked" not in card(check="text", warnings=[])
    assert "Parsed and schema-checked" not in card(warnings=[])                   # a hunt stored before 3.0
    assert "Static check" in card(check="text", warnings=["unbalanced ()"])


def test_an_auto_corrected_query_names_the_check_that_flagged_it():
    out = card(check="parser", warnings=[], repaired={"fixed": [PARSER_ERR[8:]], "note": "Used IPAddress instead."})
    assert "KQL parser flagged this query" in out and "auto-corrected" in out and "Used IPAddress instead." in out
    assert "Parsed and schema-checked" in out          # the corrected query is what was parsed


# --- 3.0 stage 2: the card claims the stage the query reached, and no more

ENGINE_ERR = "Relop semantic error: SEM0420: Regex pattern is ill-formed: (["
ADVICE = "lookback over 30 days (Advanced Hunting keeps 30 days)"


def test_a_query_that_ran_on_the_engine_says_what_that_shows_and_what_it_does_not():
    out = card(check="engine", rejected=False, warnings=[])
    assert "Ran without error on a local Kusto engine" in out and "empty tables" in out
    assert "not that it would match anything" in out
    assert "never on real data" in out and "not executed" not in out and "⚠" not in out
    assert "Parsed and schema-checked" not in out


def test_a_query_the_engine_rejected_is_shown_in_the_engine_s_words_and_is_not_called_run():
    out = card(check="engine", rejected=True, warnings=[ENGINE_ERR])
    assert "⚠" in out and "local Kusto engine rejected this query" in out and "SEM0420" in out
    assert "Ran without error" not in out and "not executed" in out


def test_advice_on_a_valid_query_is_never_called_a_rejection():
    out = card(check="parser", rejected=False, warnings=[ADVICE])
    assert "rejected" not in out and "Parsed and schema-checked" in out and ADVICE in out
    out = card(check="engine", rejected=False, warnings=[ADVICE])
    assert "rejected" not in out and "Ran without error" in out and ADVICE in out


def test_an_auto_corrected_query_names_the_check_that_flagged_the_original():
    fixed = {"fixed": [PARSER_ERR[8:]], "note": "Used IPAddress instead."}
    out = card(check="engine", rejected=False, warnings=[], repaired=dict(fixed, check="parser"))
    assert "KQL parser flagged this query" in out and "Ran without error" in out     # the fix is what ran
    out = card(check="engine", rejected=False, warnings=[], repaired=dict(fixed, fixed=[ENGINE_ERR], check="engine"))
    assert "local Kusto engine flagged this query" in out
    out = card(check="engine", rejected=False, warnings=[], repaired=dict(fixed, fixed=[ADVICE], check=None))
    assert "The query check flagged this query" in out and "engine flagged" not in out


# --- 3.0 stage 3: the card says what the planted-row test showed, in whose words, and what it cannot show

ATTACK = {"story": "On ws-01, w3wp.exe started cmd.exe <script>.", "rows": 12, "matched": 2}
BENIGN = {"story": "On web-02, w3wp.exe compiled a page.", "rows": 5, "matched": 0}


def planted_card(verdict, attack=ATTACK, benign=BENIGN):
    return card(check="engine", rejected=False, warnings=[],
                planted={"verdict": verdict, "attack": attack, "benign": benign, "tested": "2026-12-24"})


def test_a_query_that_found_the_planted_attack_and_ignored_the_lookalike_says_so_without_alarm():
    out = planted_card("matched")
    assert ("Planted-row test: matched the planted attack (2 result rows from 12 planted rows) "
            "and returned nothing for the benign lookalike." in out)
    assert "Attack rows:" in out and "Benign rows:" in out and "On web-02, w3wp.exe compiled a page." in out
    assert "&lt;script&gt;" in out and "<script>" not in out
    assert "⚠" not in out and "Ran without error on a local Kusto engine" in out


def test_the_planted_test_is_never_presented_as_real_data():
    out = planted_card("matched")
    assert "synthetic" in out and "without seeing the query" in out and "not that it fires on real telemetry" in out
    assert "it has run only on empty tables and on synthetic test rows, never on real data" in out


def test_matching_the_lookalike_too_is_shown_as_noise_to_expect_not_as_a_failure():
    out = planted_card("matched_both", benign=dict(BENIGN, matched=1))
    assert "and also the benign lookalike (1 result row)" in out and "Expect results like" in out
    assert "⚠" not in out


def test_missing_the_planted_attack_is_a_warning_that_asks_for_a_read():
    out = planted_card("missed", attack=dict(ATTACK, matched=0))
    assert "⚠ Planted-row test: did not match the planted attack (0 result rows from 12 planted rows)" in out
    assert "read the logic before you run it" in out and "Attack rows:" in out


def test_a_test_with_no_usable_lookalike_shows_the_attack_alone():
    out = planted_card("matched", benign=None)
    assert "matched the planted attack (2 result rows from 12 planted rows)." in out and "Benign rows:" not in out


def test_a_card_without_a_planted_test_says_nothing_about_one():
    out = card(check="engine", rejected=False, warnings=[])
    assert "Planted-row" not in out and "synthetic" not in out


def test_the_correction_note_comes_before_the_planted_test_because_the_corrected_query_is_what_was_tested():
    out = card(check="engine", rejected=False, warnings=[], repaired={"fixed": ["x"], "note": "n", "check": "parser"},
               planted={"verdict": "matched", "attack": ATTACK, "benign": BENIGN, "tested": "2026-12-24"})
    assert out.index("auto-corrected before sending") < out.index("Planted-row test")



# --- 3.0 detection kit: the nomination carries a rule sheet in the order of Defender's wizard

from huntagent import readiness

RULE = {"frequency": "24h", "tactic": "Persistence", "techniques": ["T1505.003"],
        "alert_title": "Shell from <b>{{DeviceName}}</b>", "alert_description": "A server process started a shell.",
        "recommended_actions": ["Isolate the device.", "Read the parent command line."]}


def facts(columns=("Timestamp", "ReportId", "DeviceId", "DeviceName"), **kw):
    base = {"errors": [], "columns": list(columns), "tables": ["DeviceProcessEvents", "DeviceFileEvents"],
            "operators": ["where", "join", "project"], "windows": [{"column": "Timestamp", "seconds": 86400, "line": 2}]}
    return dict(base, **kw)


def sheet_email(parsed="default", rule=RULE):
    nom = {"name": "IIS worker spawning a shell", "theme": "IIS post-exploitation", "severity": "high",
           "rationale": "Seen on two days.", "attack": [{"id": "T1505.003", "name": "Web Shell"}],
           "tables": ["DeviceProcessEvents"], "unknown_tables": [], "source_hunt_ids": ["H1"], "starter_query": SQ,
           "false_positives": ["app pools that shell out"], "validation_steps": ["Run over 30 days"]}
    if rule:
        nom["rule"] = rule
    nom["readiness"] = readiness.check(nom, facts() if parsed == "default" else parsed)
    return _rollup(result={"summary": "s", "themes": [], "runners_up": [], "nomination": nom})


def test_the_rule_sheet_follows_the_wizard_order_and_escapes_the_model_s_text():
    out = sheet_email()
    order = ["Rule sheet", "Detection name", "Frequency", "Every 24 hours", "Alert title", "Severity", "Category",
             "Tactic", "Techniques", "Description", "Recommended actions", "Impacted entities", "Automated actions",
             ">Scope<"]              # the fixture's tuning text also says "Scope to 7 days"
    places = [out.index(word) for word in order]
    assert places == sorted(places)
    assert "Shell from &lt;b&gt;{{DeviceName}}&lt;/b&gt;" in out and "<b>{{DeviceName}}" not in out
    assert "1. Isolate the device. 2. Read the parent command line." in out
    assert "DeviceId, DeviceName" in out


def test_the_rule_sheet_comes_after_the_query_and_before_the_validation_steps():
    out = sheet_email()
    assert out.index("<pre") < out.index("Rule sheet") < out.index("Run over 30 days")


def test_a_ready_rule_says_so_and_says_what_was_not_checked():
    out = sheet_email()
    assert "meets what Microsoft documents for a custom detection rule" in out
    assert "150 alerts" in out and "Not rule-ready" not in out
    assert "cannot run as Continuous (NRT): reads 2 tables; uses join" in out      # a note, not a failure


def test_a_rule_that_is_not_ready_names_what_is_missing():
    out = sheet_email(facts(columns=["Timestamp", "DeviceName"]))
    assert "Not rule-ready yet" in out and "does not return ReportId" in out
    assert "meets what Microsoft documents" not in out


def test_readiness_that_could_not_be_checked_is_never_presented_as_a_pass():
    out = sheet_email(parsed=None)
    assert "Rule readiness was not checked" in out and "no parser" in out
    assert "meets what Microsoft documents" not in out and "Detection name" in out   # the settings still show


def test_a_nomination_without_rule_settings_has_no_rule_sheet():
    assert "Rule sheet" not in sheet_email(rule=None)
    assert "Rule sheet" not in _rollup()                     # a roll-up stored before the kit existed


# --- 3.0 detection kit: the query shown for a nomination is the one to paste

COMMENTED = "// why\nDeviceProcessEvents // the table\n| take 1"


def test_a_verified_comment_free_copy_is_the_query_the_card_shows():
    out = card(kql=COMMENTED, paste={"kql": "DeviceProcessEvents\n| take 1", "comments": 2, "proof": "planted"})
    shown = out.split("<pre")[1].split("</pre>")[0]
    assert "// why" not in shown and "DeviceProcessEvents\n| take 1" in shown
    assert "Comment-free copy for the wizard: it gave the same result on the planted rows" in out


def test_when_no_copy_could_be_verified_the_comments_stay_and_the_card_says_so():
    out = card(kql=COMMENTED, paste=None)
    assert "// why" in out.split("<pre")[1].split("</pre>")[0] and "comments left in" in out


def test_a_query_that_had_no_comments_or_no_copy_step_says_nothing_about_copies():
    assert "omment" not in card(kql="DeviceProcessEvents\n| take 1", paste={"kql": "DeviceProcessEvents\n| take 1",
                                                                            "comments": 0, "proof": "same"})
    assert "comments left in" not in card(kql=COMMENTED)                     # a daily hunt: no copy was attempted


def test_the_nomination_card_names_the_kit_folder():
    nom = {"name": "n", "severity": "low", "rationale": "r", "attack": [], "tables": [], "source_hunt_ids": [],
           "starter_query": SQ, "false_positives": [], "validation_steps": [], "file": "library/nominations/x.kql",
           "kit": "kits/2026-W52_n"}
    out = _rollup(result={"summary": "s", "themes": [], "runners_up": [], "nomination": nom})
    assert "hunt-agent/kits/2026-W52_n/" in out and "rule.kql" in out and "library/nominations/x.kql" not in out


# --- the logic audit of 2026-12-28: the card says what the query checks, what it leaves to the analyst,
#     what neither can see, what code found in the query's logic, and what the review call did

NEW_CARD = dict(H, tables=["DeviceEvents", "DeviceRegistryEvents"],
                look_for=["DeviceEvents: remote threads into a <b>browser</b>."],
                follow_up=["DeviceRegistryEvents: the service key."],
                blind_spots=["A stealer that reads the file in place leaves no file event."],
                starter_query=dict(SQ, check="parser", rejected=False, reads=["DeviceEvents"], logic_check=[]))


def test_the_card_separates_what_the_query_checks_from_what_is_left_to_the_analyst():
    out = render.hypothesis_card(NEW_CARD, REG)
    checks, pivots, blind = (out.index("the starter query checks these"), out.index("Follow up by hand"),
                             out.index("What this hunt cannot see"))
    assert checks < out.index("<pre") < pivots < blind < out.index("Likely false positives")
    assert "remote threads into a &lt;b&gt;browser" in out and "the service key." in out
    assert "reads the file in place" in out and "not in the starter query" in out


def test_tables_are_shown_by_whether_the_query_reads_them():
    out = render.hypothesis_card(NEW_CARD, REG)
    tables = out[out.index("<b>Tables"):out.index("the starter query checks these")]
    assert tables.index("in the starter query") < tables.index("DeviceEvents") < tables.index("for the follow up") \
        < tables.index("DeviceRegistryEvents")


def test_a_hunt_stored_before_the_new_fields_renders_as_it_did():
    out = render.hypothesis_card(dict(H, starter_query=SQ), REG)
    assert "<b>Look for:</b>" in out and "Follow up by hand" not in out and "What this hunt cannot see" not in out
    assert "in the starter query" not in out and "Logic check" not in out and "Reviewed before sending" not in out


def test_logic_findings_are_listed_one_per_line_under_the_query_s_label_and_are_not_called_a_rejection():
    sq = dict(NEW_CARD["starter_query"], logic_check=["line 4: excludes by file name alone (<x>)",
                                                      "line 9: SignalCount is counted in fixed 1h bins"])
    out = render.hypothesis_card(dict(NEW_CARD, starter_query=sq), REG)
    assert "Logic check" in out and "2 things" in out and "rejected this query" not in out
    assert "line 4: excludes by file name alone (&lt;x&gt;)" in out and "fixed 1h bins" in out
    assert out.index("Logic check") < out.index("<pre")


def test_a_note_that_the_hypothesis_outruns_the_query_is_shown_under_it():
    out = render.hypothesis_card(dict(NEW_CARD, card_notes=["the hypothesis names DeviceRegistryEvents, which the query never reads"]), REG)
    assert out.index("Hypothesis:") < out.index("hypothesis names DeviceRegistryEvents") < out.index("Why today")


def _reviewed(**review):
    return render.hypothesis_card(dict(NEW_CARD, review=review), REG)


def _finding(problem, fixed=True, severity="high", note="n"):
    return {"severity": severity, "problem": problem, "fixed": fixed, "note": note}


def test_a_revised_hunt_says_it_was_reviewed_and_what_was_fixed():
    out = _reviewed(revised=True, findings=[_finding("The allowlist was by <name> alone.", note="Tied to the folder."),
                                            _finding("Fixed hourly bins.", severity="medium")])
    assert "Reviewed before sending" in out and "2 logic faults fixed" in out
    assert "The allowlist was by &lt;name&gt; alone." in out and "Tied to the folder." in out and "Fixed hourly bins." in out
    assert "left open" not in out


def test_open_findings_are_shown_as_work_for_the_analyst():
    out = _reviewed(revised=True, findings=[_finding("A"), _finding("No telemetry for COM abuse.", fixed=False,
                                                                    note="Nothing in Defender records it.")])
    assert "1 logic fault fixed" in out and "1 left open" in out
    assert "No telemetry for COM abuse." in out and "Nothing in Defender records it." in out


def test_a_refused_revision_says_the_hunt_went_out_as_written_and_why():
    out = _reviewed(revised=False, refused="the revised query did not pass the query check: line 2: bad",
                    findings=[_finding("A", fixed=False)])
    assert "sent as written" in out and "did not pass the query check" in out and "1 left open" in out


def test_a_clean_review_is_one_quiet_line():
    out = _reviewed(revised=False, findings=[])
    assert "Reviewed before sending" in out and "no logic fault" in out


def test_a_long_list_of_fixes_is_cut_and_counted():
    out = _reviewed(revised=True, findings=[_finding(f"Problem {n}.") for n in range(1, 12)])
    assert "11 logic faults fixed" in out and "Problem 6." in out and "Problem 7." not in out and "and 5 more" in out


def test_the_nomination_card_shows_blind_spots_and_its_review():
    out = _rollup()
    assert "What this rule cannot see" not in out and "Reviewed before sending" not in out
    res = _rollup.__defaults__ if False else None
    nom = {"name": "x", "severity": "high", "rationale": "r", "attack": [], "tables": [], "unknown_tables": [],
           "source_hunt_ids": [], "starter_query": SQ, "false_positives": [], "validation_steps": [],
           "blind_spots": ["Renamed <b>tools</b>."], "review": {"revised": False, "findings": []}}
    out = render.nomination_card(nom, {})
    assert "What this rule cannot see" in out and "Renamed &lt;b&gt;tools" in out and "Reviewed before sending" in out
