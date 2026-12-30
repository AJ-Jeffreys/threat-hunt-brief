import json
from datetime import datetime, timezone

import pytest

from huntagent import llm


def cli(payload, **kw):
    d = {"type": "result", "subtype": "success", "is_error": False, "result": json.dumps(payload),
         "structured_output": payload, "modelUsage": {"claude-opus-5-6": {}}, "num_turns": 2}
    d.update(kw)
    return json.dumps(d)


OK = {"landscape": "x", "hypotheses": [{"rank": i} for i in (1, 2, 3)], "also_notable": []}


def test_parse_structured_output():
    out, meta = llm.parse_cli_output(cli(OK))
    assert len(out["hypotheses"]) == 3 and meta["model"] == "claude-opus-5-6"


def test_parse_falls_back_to_result_text():
    out, _ = llm.parse_cli_output(cli(OK, structured_output=None))
    assert out["landscape"] == "x"


@pytest.mark.parametrize("bad", [
    "not json",
    cli(OK, is_error=True, subtype="error_during_execution"),
    cli({"landscape": "x", "hypotheses": [{"rank": 1}], "also_notable": []}),
])
def test_parse_rejects_bad_output(bad):
    with pytest.raises(llm.LLMError):
        llm.parse_cli_output(bad)


def test_command_is_locked_down():
    cmd = llm._command("SYS")
    for flag in ("--tools", "--setting-sources", "--strict-mcp-config", "--disable-slash-commands",
                 "--no-session-persistence", "--json-schema"):
        assert flag in cmd
    assert cmd[cmd.index("--tools") + 1] == ""
    assert "--bare" not in cmd            # --bare forbids OAuth: would break subscription auth


def test_clean_env_drops_secrets(monkeypatch):
    monkeypatch.setenv("OTX_API_KEY", "secret")
    monkeypatch.setenv("CLAUDECODE", "1")
    env = llm._clean_env()
    assert "OTX_API_KEY" not in env and "CLAUDECODE" not in env and "HOME" in env


def test_clean_env_passes_only_oauth_token(monkeypatch, tmp_path):
    f = tmp_path / "hunt.env"
    f.write_text("OTX_API_KEY=x\nANTHROPIC_API_KEY=sk-ant-x\nCLAUDE_CODE_OAUTH_TOKEN=tok123\n")
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN", raising=False)
    monkeypatch.setattr(llm, "HUNT_ENV", f)
    env = llm._clean_env()
    assert env["CLAUDE_CODE_OAUTH_TOKEN"] == "tok123"
    assert "ANTHROPIC_API_KEY" not in env and "OTX_API_KEY" not in env



def test_model_label_is_main_model_not_helper():
    payload = {"landscape": "x", "also_notable": [],
               "hypotheses": [{"rank": i} for i in (1, 2, 3)]}
    out = json.dumps({"subtype": "success", "is_error": False, "structured_output": payload,
                      "modelUsage": {"claude-haiku-4-5-20251001": {"outputTokens": 12},
                                     "claude-opus-5-6": {"outputTokens": 9000}}})
    _, meta = llm.parse_cli_output(out)
    assert meta["model"] == "claude-opus-5-6"


def test_model_pinned_by_full_name():
    assert llm.MODEL.startswith("claude-opus-")

def test_prompt_contains_sections():
    p = llm.build_prompt("2026-10-28", datetime(2026, 10, 27, tzinfo=timezone.utc),
                         datetime(2026, 10, 28, tzinfo=timezone.utc), {"Endpoint (MDE)": ["DeviceProcessEvents"]},
                         {"CloudDnsEvents"}, [], [], "[R1] thing")
    for tag in ("<defender_tables>", "<existing_detections>", "<recent_hypotheses>", "<intel_bundle>"):
        assert tag in p
    assert "first brief" in p and "[R1] thing" in p


# --- the query-repair call reuses the same locked-down CLI invocation

def test_command_takes_the_schema_for_the_call():
    cmd = llm._command("SYS", llm.REPAIR_SCHEMA)
    assert json.loads(cmd[cmd.index("--json-schema") + 1]) == llm.REPAIR_SCHEMA
    assert json.loads(llm._command("SYS")[cmd.index("--json-schema") + 1]) == llm.SCHEMA


def test_parse_structured_is_not_tied_to_the_brief_shape():
    out, meta = llm.parse_structured(cli({"repairs": []}))
    assert out == {"repairs": []} and meta["model"] == "claude-opus-5-6"


def _fake_cli(monkeypatch, stdout, returncode=0):
    calls = []

    def run(cmd, **kw):
        calls.append((cmd, kw))
        return type("P", (), {"returncode": returncode, "stdout": stdout, "stderr": "boom"})()
    monkeypatch.setattr(llm.subprocess, "run", run)
    return calls


def test_repair_asks_once_with_the_repair_schema(monkeypatch):
    calls = _fake_cli(monkeypatch, cli({"repairs": [{"rank": 1}]}))
    repairs, meta = llm.repair("PROMPT")
    assert repairs == [{"rank": 1}] and len(calls) == 1
    cmd, kw = calls[0]
    assert kw["input"] == "PROMPT" and json.loads(cmd[cmd.index("--json-schema") + 1]) == llm.REPAIR_SCHEMA


def test_repair_failure_raises_after_a_single_attempt(monkeypatch):
    calls = _fake_cli(monkeypatch, "", returncode=1)
    with pytest.raises(llm.LLMError):
        llm.repair("PROMPT")
    assert len(calls) == 1


def test_analyze_still_retries_and_validates_three_hypotheses(monkeypatch):
    calls = _fake_cli(monkeypatch, cli({"landscape": "x", "hypotheses": [], "also_notable": []}))
    with pytest.raises(llm.LLMError):
        llm.analyze("PROMPT")
    assert len(calls) == 2


def _prompt(**kw):
    return llm.build_prompt("2026-12-17", datetime(2026, 12, 7, 15, tzinfo=timezone.utc),
                            datetime(2026, 12, 17, 15, tzinfo=timezone.utc), {"Endpoint (MDE)": ["DeviceProcessEvents"]},
                            set(), [], [], "[R1] thing", **kw)


def test_catch_up_brief_tells_the_model_the_window_is_long():
    p = _prompt(missed_days=7)
    assert "catch-up" in p and "7 weekday" in p and "10 days" in p


def test_normal_brief_has_no_catch_up_note():
    assert "catch-up" not in _prompt()


# --- the Friday roll-up call

ROLLUP_OK = {"summary": "s", "themes": [], "nomination": {"name": "x"}, "runners_up": []}


def test_rollup_call_uses_the_rollup_schema_and_prompt(monkeypatch):
    calls = _fake_cli(monkeypatch, cli(ROLLUP_OK))
    out, meta = llm.rollup("PROMPT")
    cmd, kw = calls[0]
    assert out["nomination"]["name"] == "x" and kw["input"] == "PROMPT"
    assert json.loads(cmd[cmd.index("--json-schema") + 1]) == llm.ROLLUP_SCHEMA
    assert cmd[cmd.index("--system-prompt") + 1] == llm.ROLLUP_PROMPT.read_text() + "\n\n" + llm.LOGIC_RULES.read_text()


def test_rollup_without_a_nomination_is_an_error(monkeypatch):
    _fake_cli(monkeypatch, cli({"summary": "s", "themes": [], "runners_up": []}))
    with pytest.raises(llm.LLMError):
        llm.rollup("PROMPT")


# --- review 2026-12-23

def test_prompt_names_sources_that_could_not_cover_the_window():
    p = _prompt(missed_days=7, gaps=["ThreatFox: the last 7 days only", "OTX: newest 80 pulses"])
    assert "ThreatFox: the last 7 days only" in p and "OTX: newest 80 pulses" in p
    assert "could not cover" not in _prompt()


def test_duplicate_ranks_are_renumbered_in_the_order_given():
    hyps = [{"rank": 1, "title": "a"}, {"rank": 2, "title": "b"}, {"rank": 2, "title": "c"}]
    out, _ = llm.parse_cli_output(cli({"landscape": "x", "hypotheses": hyps, "also_notable": []}))
    assert [(h["rank"], h["title"]) for h in out["hypotheses"]] == [(1, "a"), (2, "b"), (3, "c")]


def test_distinct_ranks_are_left_as_the_model_gave_them():
    hyps = [{"rank": 3, "title": "a"}, {"rank": 1, "title": "b"}, {"rank": 2, "title": "c"}]
    out, _ = llm.parse_cli_output(cli({"landscape": "x", "hypotheses": hyps, "also_notable": []}))
    assert [(h["rank"], h["title"]) for h in out["hypotheses"]] == [(3, "a"), (1, "b"), (2, "c")]


# --- 3.0: the model writes queries with the documented columns in front of it

def test_the_prompt_lists_every_offered_table_with_its_columns_and_types():
    cols = {"DeviceProcessEvents": {"Timestamp": "datetime", "FileName": "string", "ProcessId": "long"},
            "CloudDnsEvents": {"Timestamp": "datetime", "QueryName": "string"},
            "NotOffered": {"X": "string"}}
    p = llm.build_prompt("2026-12-24", datetime(2026, 12, 23, 15, tzinfo=timezone.utc),
                         datetime(2026, 12, 24, 15, tzinfo=timezone.utc), {"Endpoint (MDE)": ["DeviceProcessEvents"]},
                         {"CloudDnsEvents"}, [], [], "[R1] thing", columns=cols)
    block = p[p.index("<table_columns>"):p.index("</table_columns>")]
    assert "DeviceProcessEvents: Timestamp (datetime), FileName, ProcessId (long)" in block
    assert "CloudDnsEvents: Timestamp (datetime), QueryName" in block
    assert "NotOffered" not in block
    assert p.index("</table_columns>") < p.index("<intel_bundle>")      # reference data before the untrusted bundle


def test_without_a_schema_on_file_the_prompt_has_no_column_block():
    assert "<table_columns>" not in _prompt()


# --- 3.0 stage 3: the documented ActionType values are in the prompt, next to the columns

def _prompt_with(action_types):
    cols = {"UrlClickEvents": {"Timestamp": "datetime", "ActionType": "string"}, "CloudAppEvents": {"ActionType": "string"}}
    return llm.build_prompt("2026-12-24", datetime(2026, 12, 23, 15, tzinfo=timezone.utc),
                            datetime(2026, 12, 24, 15, tzinfo=timezone.utc), {"Email": ["UrlClickEvents"]},
                            {"CloudAppEvents"}, [], [], "[R1] thing", columns=cols, action_types=action_types)


def test_prompt_lists_documented_action_types_for_the_offered_tables_that_have_a_list():
    p = _prompt_with({"UrlClickEvents": ["ClickAllowed", "ClickBlocked"], "NotOffered": ["X"]})
    block = p[p.index("<action_types>"):p.index("</action_types>")]
    assert "UrlClickEvents: ClickAllowed, ClickBlocked" in block
    assert "NotOffered" not in block and "CloudAppEvents:" not in block
    assert p.index("</table_columns>") < p.index("<action_types>") < p.index("<intel_bundle>")


def test_without_a_reference_list_the_prompt_has_no_action_type_block():
    assert "<action_types>" not in _prompt_with({}) and "<action_types>" not in _prompt()


# --- 3.0 stage 3: the row writer for the planted test is the same locked-down call, asked once

ROWS = {"attack": {"story": "a", "shared": {}, "rows": [{"table": "T", "minutes_ago": 5, "values": {"A": "1"}}]},
        "benign": {"story": "b", "shared": {}, "rows": []}}


def test_write_rows_asks_once_with_its_own_prompt_schema_effort_and_a_short_timeout(monkeypatch):
    calls = _fake_cli(monkeypatch, cli(ROWS))
    out, meta = llm.write_rows("PROMPT")
    assert out == ROWS and len(calls) == 1
    cmd, kw = calls[0]
    assert kw["input"] == "PROMPT" and kw["timeout"] == llm.ROWS_TIMEOUT_S <= 5 * 60
    assert json.loads(cmd[cmd.index("--json-schema") + 1]) == llm.ROWS_SCHEMA
    assert cmd[cmd.index("--system-prompt") + 1] == llm.ROWS_PROMPT.read_text()
    assert cmd[cmd.index("--effort") + 1] == llm.ROWS_EFFORT and cmd[cmd.index("--model") + 1] == llm.MODEL
    assert cmd[cmd.index("--tools") + 1] == "" and "--bare" not in cmd


def test_the_other_calls_keep_the_project_s_effort(monkeypatch):
    calls = _fake_cli(monkeypatch, cli({"repairs": []}))
    llm.repair("PROMPT")
    assert calls[0][0][calls[0][0].index("--effort") + 1] == llm.EFFORT == "high"


def test_write_rows_fails_once_and_plainly(monkeypatch):
    calls = _fake_cli(monkeypatch, "", returncode=1)
    with pytest.raises(llm.LLMError):
        llm.write_rows("PROMPT")
    assert len(calls) == 1
    _fake_cli(monkeypatch, cli({"attack": "none"}))
    with pytest.raises(llm.LLMError):
        llm.write_rows("PROMPT")


def test_the_rows_schema_lets_a_row_name_any_column_and_holds_every_value_as_text():
    row = llm.ROWS_SCHEMA["properties"]["attack"]["properties"]["rows"]["items"]
    assert row["properties"]["values"] == {"type": "object", "additionalProperties": {"type": "string"}}
    assert set(row["required"]) == {"table", "minutes_ago", "values"} and "repeat" in row["properties"]
    assert "maxItems" not in json.dumps(llm.ROWS_SCHEMA)          # counts are capped in planted.expand instead


def test_the_row_writer_s_instructions_keep_it_blind_to_the_query_and_indicators_out_of_the_story():
    text = llm.ROWS_PROMPT.read_text()
    assert "You will not see the query's logic" in text and "<query_settings>" in text
    assert "Do not put domains, URLs, IP addresses or hashes in a story" in text



# --- 3.0 detection kit: the roll-up is asked for the rule's settings

def test_the_rollup_schema_asks_for_rule_settings_the_wizard_takes():
    nom = llm.ROLLUP_SCHEMA["properties"]["nomination"]
    rule = nom["properties"]["rule"]
    assert "rule" in nom["required"] and rule["additionalProperties"] is False
    assert sorted(rule["required"]) == ["alert_description", "alert_title", "frequency", "recommended_actions",
                                        "tactic", "techniques"]
    assert rule["properties"]["frequency"]["enum"] == ["24h", "12h", "3h", "1h", "continuous"]
    from huntagent import readiness
    assert rule["properties"]["frequency"]["enum"] == list(readiness.FREQUENCIES)
    assert rule["properties"]["tactic"]["enum"] == readiness.TACTICS
    assert "Stealth" in rule["properties"]["tactic"]["enum"] and "Defense Evasion" not in rule["properties"]["tactic"]["enum"]
    prompt = llm.ROLLUP_PROMPT.read_text()
    for needle in ("`rule`", "`ReportId`", "`frequency`", "`alert_title`", "{{", "`recommended_actions`"):
        assert needle in prompt, needle


# --- the logic audit of 2026-12-28: shared rules for every call that writes a query, new card fields, a review call

BRIEF_OK = {"landscape": "x", "also_notable": [],
            "hypotheses": [{"rank": 1, "title": "a"}, {"rank": 2, "title": "b"}, {"rank": 3, "title": "c"}]}


def test_the_calls_that_write_a_query_are_given_the_shared_logic_rules(monkeypatch):
    rules = llm.LOGIC_RULES.read_text()
    assert rules.strip()
    calls = _fake_cli(monkeypatch, cli(BRIEF_OK))
    llm.analyze("PROMPT")
    cmd, _ = calls[0]
    assert cmd[cmd.index("--system-prompt") + 1] == llm.SYSTEM_PROMPT.read_text() + "\n\n" + rules


def test_the_narrow_calls_are_not_given_the_logic_rules(monkeypatch):
    calls = _fake_cli(monkeypatch, cli({"attack": {"story": "s", "shared": {}, "rows": []}, "benign": {}}))
    llm.write_rows("PROMPT")
    assert calls[0][0][calls[0][0].index("--system-prompt") + 1] == llm.ROWS_PROMPT.read_text()


def test_the_brief_schema_separates_what_the_query_checks_from_what_it_leaves_out():
    h = llm.HYPOTHESIS
    assert {"look_for", "follow_up", "blind_spots"} <= set(h["required"])
    assert h["properties"]["follow_up"] == h["properties"]["blind_spots"] == {"type": "array", "items": {"type": "string"}}
    nom = llm.ROLLUP_SCHEMA["properties"]["nomination"]
    assert "blind_spots" in nom["required"] and "blind_spots" in nom["properties"]
    system = llm.SYSTEM_PROMPT.read_text()
    for needle in ("`look_for`", "`follow_up`", "`blind_spots`"):
        assert needle in system, needle
    assert "`blind_spots`" in llm.ROLLUP_PROMPT.read_text()


REVIEW_OK = {"reviews": [{"rank": 1, "findings": [], "revised": False}]}


def test_review_asks_once_with_its_own_prompt_schema_and_the_logic_rules(monkeypatch):
    calls = _fake_cli(monkeypatch, cli(REVIEW_OK))
    reviews, meta = llm.review("PROMPT")
    assert reviews == REVIEW_OK["reviews"] and len(calls) == 1
    cmd, kw = calls[0]
    assert kw["input"] == "PROMPT" and kw["timeout"] == llm.REVIEW_TIMEOUT_S
    assert json.loads(cmd[cmd.index("--json-schema") + 1]) == llm.REVIEW_SCHEMA
    assert cmd[cmd.index("--system-prompt") + 1] == llm.REVIEW_PROMPT.read_text() + "\n\n" + llm.LOGIC_RULES.read_text()


def test_review_fails_once_and_plainly(monkeypatch):
    calls = _fake_cli(monkeypatch, "", returncode=1)
    with pytest.raises(llm.LLMError):
        llm.review("PROMPT")
    assert len(calls) == 1
    _fake_cli(monkeypatch, cli({"nothing": 1}))
    with pytest.raises(llm.LLMError):
        llm.review("PROMPT")


def test_the_review_schema_returns_findings_and_the_whole_revised_card():
    item = llm.REVIEW_SCHEMA["properties"]["reviews"]["items"]
    assert sorted(item["required"]) == ["blind_spots", "false_positives", "findings", "follow_up", "hypothesis",
                                        "look_for", "rank", "revised", "starter_query"]
    assert item["properties"]["starter_query"] == llm.STARTER_QUERY
    finding = item["properties"]["findings"]["items"]
    assert sorted(finding["required"]) == ["fixed", "note", "problem", "severity"]
    assert finding["properties"]["severity"]["enum"] == ["high", "medium", "low"]
