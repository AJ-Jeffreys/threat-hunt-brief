from huntagent import grounding as g
from huntagent import repair

TABLES = {"EntraIdSignInEvents", "UrlClickEvents", "DeviceProcessEvents"}
COLS = {"EntraIdSignInEvents": ["Timestamp", "ErrorCode", "AccountUpn", "IPAddress", "Application", "EndpointCall"],
        "UrlClickEvents": ["Timestamp", "AccountUpn", "Url"]}
HAY = g.normalize("[R1] sample indicators: domain=evil-cdn[.]net; IPv4=203.0.113.77")

# the mistake the checker really catches: a Sentinel SigninLogs column on a Defender table
BAD = "EntraIdSignInEvents\n| where Timestamp > ago(7d) and ResultType == 0\n| project Timestamp, AccountUpn, IPAddress"
GOOD = BAD.replace("ResultType", "ErrorCode")


def checked(kql, rank=1):
    sq = {"kql": kql, "why_this_query": "w", "logic": ["filters on ResultType"], "tuning": ["t"]}
    return {"rank": rank, "title": f"hunt {rank}", "hypothesis": "If X then Y.", "tables": ["EntraIdSignInEvents"],
            "starter_query": g.check_query(sq, HAY, [], TABLES, COLS)}


def fix(rank, kql, note="Swapped ResultType for ErrorCode."):
    return {"rank": rank, "change_note": note,
            "starter_query": {"kql": kql, "why_this_query": "w2", "logic": ["filters on ErrorCode"], "tuning": ["t"]}}


def test_only_flagged_queries_that_exist_are_sent_for_repair():
    no_query = dict(checked(GOOD, 3), starter_query={"kql": "", "warnings": ["no query was produced"]})
    assert [h["rank"] for h in repair.flagged([checked(BAD, 1), checked(GOOD, 2), no_query])] == [1]


def test_prompt_carries_the_warning_the_query_and_the_real_columns():
    p = repair.build_prompt(repair.flagged([checked(BAD)]), TABLES, COLS)
    assert BAD in p and "not in the Microsoft Learn schema" in p and "ResultType" in p
    assert "ErrorCode" in p and "EndpointCall" in p      # documented columns of the table the query reads
    assert "DeviceProcessEvents" in p                    # the valid table list


def test_cleaner_repair_replaces_the_query_and_records_what_was_fixed():
    hyps = [checked(BAD)]
    notes = repair.apply(hyps, [fix(1, GOOD)], HAY, TABLES, COLS)
    sq = hyps[0]["starter_query"]
    assert sq["kql"] == GOOD and sq["warnings"] == [] and sq["logic"] == ["filters on ErrorCode"]
    assert "ResultType" in " ".join(sq["repaired"]["fixed"])
    assert sq["repaired"]["note"] == "Swapped ResultType for ErrorCode."
    assert notes and "#1" in notes[0]


def test_repair_that_is_not_cleaner_is_rejected():
    hyps = [checked(BAD)]
    repair.apply(hyps, [fix(1, BAD.replace("ResultType", "StatusCode"))], HAY, TABLES, COLS)
    assert hyps[0]["starter_query"]["kql"] == BAD and "repaired" not in hyps[0]["starter_query"]


def test_repair_that_adds_an_unverified_indicator_is_rejected():
    hyps = [checked(BAD)]
    repair.apply(hyps, [fix(1, GOOD + '\n| where IPAddress == "198.51.100.9"')], HAY, TABLES, COLS)
    assert hyps[0]["starter_query"]["kql"] == BAD


def test_repair_for_a_query_that_was_not_flagged_is_ignored():
    hyps = [checked(GOOD, 2)]
    repair.apply(hyps, [fix(2, "SigninLogs | take 1")], HAY, TABLES, COLS)
    assert hyps[0]["starter_query"]["kql"] == GOOD


def test_empty_or_malformed_repairs_change_nothing():
    hyps = [checked(BAD)]
    repair.apply(hyps, [{"rank": 1}, "junk", fix(1, "  ")], HAY, TABLES, COLS)
    assert hyps[0]["starter_query"]["kql"] == BAD


# --- the whole pass, as the daily run calls it

def test_run_makes_no_call_when_nothing_is_flagged():
    def ask(_prompt):
        raise AssertionError("no query was flagged: Claude must not be called")
    assert repair.run([checked(GOOD)], HAY, TABLES, COLS, ask=ask) == []


def test_run_swaps_in_a_cleaner_query():
    hyps = [checked(BAD)]
    notes = repair.run(hyps, HAY, TABLES, COLS, ask=lambda prompt: ([fix(1, GOOD)], {}))
    assert hyps[0]["starter_query"]["kql"] == GOOD and "repaired" in notes[0]


def test_run_keeps_the_originals_when_the_call_fails():
    from huntagent import llm

    def ask(_prompt):
        raise llm.LLMError("timed out after 300s")
    hyps = [checked(BAD)]
    notes = repair.run(hyps, HAY, TABLES, COLS, ask=ask)
    assert hyps[0]["starter_query"]["kql"] == BAD and "timed out" in notes[0]


# --- review 2026-12-23: one warning line can name several columns

TWO = "EntraIdSignInEvents\n| where Timestamp > ago(7d) and (ResultType == 0\n| project Timestamp, AccountUpn"


def test_repair_that_trades_one_problem_for_new_ones_is_rejected():
    worse = ("EntraIdSignInEvents\n| where Timestamp > ago(7d) and (ResultType == 0)"
             "\n| project Timestamp, AppDisplayName, ClientAppUsed, UserPrincipalName")
    hyps = [checked(TWO)]
    assert len(hyps[0]["starter_query"]["warnings"]) == 2            # unbalanced bracket + one unknown column
    assert len(g.lint_kql(worse, TABLES, COLS)) == 1                 # fewer lines, but four unknown columns
    notes = repair.apply(hyps, [fix(1, worse)], HAY, TABLES, COLS)
    assert hyps[0]["starter_query"]["kql"] == TWO and "original kept" in notes[0]


def test_partial_repair_is_kept_and_claims_only_what_went_away():
    better = TWO.replace("(ResultType == 0", "(ResultType == 0)")
    hyps = [checked(TWO)]
    repair.apply(hyps, [fix(1, better)], HAY, TABLES, COLS)
    sq = hyps[0]["starter_query"]
    assert sq["kql"] == better and sq["repaired"]["fixed"] == ["unbalanced ()"]
    assert any("ResultType" in w for w in sq["warnings"])            # still flagged on the card


# --- 3.0: the parser's own words reach the repair call, and so do column types

TYPED = {"EntraIdSignInEvents": {"Timestamp": "datetime", "ErrorCode": "int", "AccountUpn": "string"},
         "UrlClickEvents": {"Timestamp": "datetime", "Url": "string"}}
PARSER_SAID = "The name 'ResultType' does not refer to any known column, table, variable or function."


def parser(monkeypatch, answers):
    """answers: {a word in the query: its parser errors}; anything else parses clean."""
    def check(kql, columns):
        for word, errs in answers.items():
            if word in kql:
                return {"errors": errs, "columns": None}
        return {"errors": [], "columns": ["Timestamp"]}
    monkeypatch.setattr(g.kqlparse, "check", check)


def test_the_repair_prompt_quotes_the_parser_and_shows_column_types(monkeypatch):
    parser(monkeypatch, {"ResultType": [{"code": "KS142", "line": 2, "message": PARSER_SAID}]})
    h = {"rank": 1, "title": "t", "hypothesis": "h",
         "starter_query": g.check_query({"kql": BAD}, HAY, [], TABLES, TYPED)}
    p = repair.build_prompt(repair.flagged([h]), TABLES, TYPED)
    assert f"- line 2: {PARSER_SAID}" in p
    assert "EntraIdSignInEvents: Timestamp (datetime), ErrorCode (int), AccountUpn" in p
    assert "UrlClickEvents:" not in p            # only the tables this query reads


def test_a_repair_is_accepted_on_the_parser_s_verdict(monkeypatch):
    parser(monkeypatch, {"ResultType": [{"code": "KS142", "line": 2, "message": PARSER_SAID}]})
    h = {"rank": 1, "title": "t", "hypothesis": "h",
         "starter_query": g.check_query({"kql": BAD}, HAY, [], TABLES, TYPED)}
    notes = repair.apply([h], [fix(1, GOOD)], HAY, TABLES, TYPED)
    assert h["starter_query"]["kql"] == GOOD and h["starter_query"]["warnings"] == []
    assert h["starter_query"]["repaired"]["fixed"] == [PARSER_SAID]
    assert h["starter_query"]["check"] == "parser" and "repaired" in notes[0]


def test_a_repair_that_trades_one_parser_error_for_another_is_refused(monkeypatch):
    other = "The name 'Status' does not refer to any known column, table, variable or function."
    parser(monkeypatch, {"ResultType": [{"code": "KS142", "line": 2, "message": PARSER_SAID}],
                         "Status": [{"code": "KS142", "line": 2, "message": other}]})
    h = {"rank": 1, "title": "t", "hypothesis": "h",
         "starter_query": g.check_query({"kql": BAD}, HAY, [], TABLES, TYPED)}
    repair.apply([h], [fix(1, BAD.replace("ResultType", "Status"))], HAY, TABLES, TYPED)
    assert h["starter_query"]["kql"] == BAD


# --- 3.0 stage 2: the note under a corrected query names the check that flagged the original

def test_a_repair_records_which_check_flagged_the_original(monkeypatch):
    hyps = [checked(BAD)]
    repair.apply(hyps, [fix(1, GOOD)], HAY, TABLES, COLS)
    assert hyps[0]["starter_query"]["repaired"]["check"] == "text"

    bad_regex = "Relop semantic error: SEM0420: Regex pattern is ill-formed: (["
    monkeypatch.setattr(g.kqlparse, "check", lambda kql, columns: {"errors": [], "columns": []})
    monkeypatch.setattr(g.kusto, "run", lambda kql: {"error": bad_regex if kql == BAD else None, "columns": None})
    hyps = [checked(BAD)]
    repair.apply(hyps, [fix(1, GOOD)], HAY, TABLES, COLS)
    sq = hyps[0]["starter_query"]
    assert sq["repaired"] == {"fixed": [bad_regex], "note": "Swapped ResultType for ErrorCode.", "check": "engine"}
    assert (sq["check"], sq["rejected"]) == ("engine", False)


def test_a_repair_of_advice_alone_is_not_pinned_on_the_parser_or_the_engine(monkeypatch):
    long = GOOD.replace("ago(7d)", "ago(90d)")
    monkeypatch.setattr(g.kqlparse, "check", lambda kql, columns: {"errors": [], "columns": []})
    monkeypatch.setattr(g.kusto, "run", lambda kql: {"error": None, "columns": []})
    hyps = [checked(long)]
    repair.apply(hyps, [fix(1, GOOD)], HAY, TABLES, COLS)
    assert hyps[0]["starter_query"]["repaired"]["check"] is None


# --- 3.0 stage 3: a query flagged for an undocumented ActionType is repaired with the documented values in hand

def test_the_repair_prompt_lists_documented_action_types_of_the_tables_the_query_reads(monkeypatch):
    monkeypatch.setattr(g.literals, "documented", lambda: {"UrlClickEvents": ["ClickAllowed", "ClickBlocked"],
                                                           "DeviceLogonEvents": ["LogonFailed"]})
    h = checked('UrlClickEvents\n| where ActionType == "Clicked" and Nope == 1')
    p = repair.build_prompt(repair.flagged([h]), TABLES, COLS)
    assert "<documented_action_types>\nUrlClickEvents: ClickAllowed, ClickBlocked\n</documented_action_types>" in p
    assert "LogonFailed" not in p


def test_the_repair_prompt_has_no_action_type_block_when_no_table_has_a_list(monkeypatch):
    monkeypatch.setattr(g.literals, "documented", lambda: {"DeviceLogonEvents": ["LogonFailed"]})
    assert "documented_action_types" not in repair.build_prompt(repair.flagged([checked(BAD)]), TABLES, COLS)



# --- 3.0 detection kit: a caller can add problems of its own to the comparison (rule readiness)

def test_extra_problems_are_compared_like_the_checker_s_own():
    def extra(h, kql):
        return set() if "AccountUpn, IPAddress, ErrorCode" in kql else {"rule readiness: does not return ErrorCode"}
    h = checked(GOOD)
    h["starter_query"]["warnings"] = ["rule readiness: does not return ErrorCode"]
    notes = repair.apply([h], [fix(1, GOOD + ", ErrorCode")], HAY, TABLES, COLS, extra=extra)
    assert "repaired (rule readiness: does not return ErrorCode)" in notes[0]
    assert h["starter_query"]["kql"].endswith("ErrorCode")
    h = checked(GOOD)
    h["starter_query"]["warnings"] = ["rule readiness: does not return ErrorCode"]
    notes = repair.apply([h], [fix(1, GOOD + " ")], HAY, TABLES, COLS, extra=extra)
    assert "not cleaner" in notes[0]


# --- a query on a deprecated table: the repair call is shown the columns of the table that replaced it

def test_the_repair_prompt_lists_the_replacement_table_s_columns_for_a_deprecated_table():
    kql = "AADSignInEventsBeta\n| where Timestamp > ago(7d) and ErrorCode == 0\n| project Timestamp, AccountUpn"
    sq = {"kql": kql, "why_this_query": "w", "logic": ["l"], "tuning": ["t"]}
    h = {"rank": 1, "title": "t", "hypothesis": "h", "starter_query": g.check_query(sq, HAY, [], TABLES, COLS)}
    assert repair.flagged([h]) == [h]
    prompt = repair.build_prompt([h], TABLES, COLS)
    assert "AADSignInEventsBeta is deprecated" in prompt and "EntraIdSignInEvents: Timestamp, ErrorCode" in prompt
