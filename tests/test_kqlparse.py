import pytest

from huntagent import kqlparse

SCHEMA = {
    "DeviceProcessEvents": {"Timestamp": "datetime", "DeviceId": "string", "DeviceName": "string",
                            "FileName": "string", "ProcessCommandLine": "string", "ProcessId": "long",
                            "ReportId": "long"},
    "EntraIdSignInEvents": {"Timestamp": "datetime", "AccountUpn": "string", "IPAddress": "string",
                            "ErrorCode": "int", "UniqueTokenId": "string"},
    "GraphAPIAuditEvents": {"Timestamp": "datetime", "AccountObjectId": "string", "RequestUri": "string"},
}
CLEAN = {"errors": [], "columns": ["Timestamp"]}


class Fake:
    """Stands in for the Node process: records what it was sent."""

    def __init__(self, fail=None, short=False):
        self.calls, self.fail, self.short = [], fail, short

    def __call__(self, payload):
        self.calls.append(payload)
        if self.fail:
            raise self.fail
        results = [{"errors": [{"code": "KS142", "message": f"bad: {q}", "line": 1}] if "Nope" in q else [],
                    "columns": ["Timestamp"]} for q in payload["queries"]]
        return {"version": "12.4.1", "results": results[:-1] if self.short else results}


def test_results_come_back_one_per_query_in_the_order_asked():
    run = Fake()
    out = kqlparse.Parser(run).check_many(["T | take 1", "T | where Nope == 1"], SCHEMA)
    assert out[0] == CLEAN
    assert out[1]["errors"] == [{"code": "KS142", "message": "bad: T | where Nope == 1", "line": 1}]
    assert run.calls[0]["schema"] == SCHEMA


def test_a_schema_without_types_is_never_sent_to_the_parser():
    run = Fake()
    p = kqlparse.Parser(run)
    assert p.check("T | take 1", {"T": ["Timestamp"]}) is None
    assert p.check("T | take 1", {}) is None and p.check("T | take 1", None) is None
    assert run.calls == []


def test_a_query_is_parsed_once_however_often_it_is_asked_about():
    run = Fake()
    p = kqlparse.Parser(run)
    p.check_many(["A | take 1", "B | take 1"], SCHEMA)
    assert p.check("A | take 1", SCHEMA) == CLEAN
    p.check_many(["B | take 1", "C | take 1"], SCHEMA)
    assert [c["queries"] for c in run.calls] == [["A | take 1", "B | take 1"], ["C | take 1"]]


def test_the_same_query_against_another_schema_is_asked_again():
    run = Fake()
    p = kqlparse.Parser(run)
    p.check("A | take 1", SCHEMA)
    p.check("A | take 1", {"Other": {"X": "string"}})
    assert len(run.calls) == 2


def test_a_failed_run_answers_none_says_why_and_is_not_tried_again():
    run = Fake(fail=kqlparse.Unavailable("node is not installed"))
    p = kqlparse.Parser(run)
    assert p.check("A | take 1", SCHEMA) is None
    assert "node is not installed" in p.broken
    assert p.check("B | take 1", SCHEMA) is None
    assert len(run.calls) == 1           # a 60-second timeout must not repeat for every query


def test_fewer_results_than_queries_is_a_failure_not_a_guess():
    p = kqlparse.Parser(Fake(short=True))
    assert p.check_many(["A | take 1", "B | take 1"], SCHEMA) is None
    assert p.broken


def test_status_names_the_parser_when_it_ran_and_the_reason_when_it_could_not():
    ok = kqlparse.Parser(Fake())
    ok.check("A | take 1", SCHEMA)
    assert "12.4.1" in ok.status()
    bad = kqlparse.Parser(Fake(fail=kqlparse.Unavailable("node is not installed")))
    bad.check("A | take 1", SCHEMA)
    assert "node is not installed" in bad.status()


# --- the real parser (Kusto.Language under Node). Skipped where it is not installed.

real = pytest.mark.skipif(not kqlparse.installed(), reason="kql parser not installed: npm ci --prefix kql --ignore-scripts")


def errors(kql):
    out = kqlparse.Parser().check(kql, SCHEMA)
    assert out is not None
    return out["errors"]


@real
def test_real_a_valid_query_has_no_errors_and_reports_the_columns_it_returns():
    out = kqlparse.Parser().check(
        'DeviceProcessEvents\n| where Timestamp > ago(7d)\n| where FileName =~ "powershell.exe"\n'
        '| project Timestamp, DeviceName, Cmd = ProcessCommandLine', SCHEMA)
    assert (out["errors"], out["columns"]) == ([], ["Timestamp", "DeviceName", "Cmd"])


@real
def test_real_an_invented_column_is_named_with_its_line():
    e = errors('DeviceProcessEvents\n| where Timestamp > ago(1d)\n| where AuthenticationProtocol == "x"')
    assert len(e) == 1 and e[0]["line"] == 3 and e[0]["code"] == "KS142"
    assert "'AuthenticationProtocol'" in e[0]["message"]


@real
def test_real_a_column_that_belongs_to_another_table_in_the_query_is_caught():
    # the text lint passes this: UniqueTokenId is a real column, of EntraIdSignInEvents
    kql = ('let signins = EntraIdSignInEvents | project AccountUpn, UniqueTokenId;\n'
           'GraphAPIAuditEvents\n| summarize Tokens = dcount(UniqueTokenId) by AccountObjectId')
    e = errors(kql)
    assert [x["line"] for x in e] == [3] and "'UniqueTokenId'" in e[0]["message"]


@real
def test_real_a_column_dropped_by_an_earlier_project_is_caught():
    e = errors('DeviceProcessEvents\n| project DeviceId\n| where FileName == "x"')
    assert len(e) == 1 and e[0]["line"] == 3


@real
def test_real_a_sentinel_table_is_an_unknown_table():
    e = errors("SigninLogs | take 1")
    assert e and "'SigninLogs'" in e[0]["message"]


@real
def test_real_a_verbatim_string_with_backslashes_is_valid():
    assert errors(r'DeviceProcessEvents | where ProcessCommandLine has @"\Users\Public\"') == []


@real
def test_real_a_backslash_quote_inside_a_verbatim_string_is_a_syntax_error():
    assert errors(r'DeviceProcessEvents | where ProcessCommandLine matches regex @"^\"?[a-z]:\\windows"')


@real
def test_real_comparing_a_datetime_with_a_string_is_a_type_error():
    e = errors('DeviceProcessEvents | where Timestamp > "yesterday"')
    assert e and "datetime" in e[0]["message"]


@real
def test_real_the_same_error_reported_twice_on_a_line_is_listed_once():
    e = errors('DeviceProcessEvents\n| where Nope == 1 or Nope == 2')
    assert len(e) == 1


# --- 3.0 stage 3: the bound tree says which table each ActionType comparison belongs to (grounding checks the values)

ACTS = dict(SCHEMA,
            DeviceProcessEvents=dict(SCHEMA["DeviceProcessEvents"], ActionType="string"),
            DeviceEvents={"Timestamp": "datetime", "DeviceId": "string", "ActionType": "string", "FileName": "string"},
            UrlClickEvents={"Timestamp": "datetime", "ActionType": "string", "Url": "string"})


def literals(kql):
    out = kqlparse.Parser().check(kql, ACTS)
    assert out is not None and out["errors"] == [], out
    return out["literals"]


@real
def test_real_action_type_comparisons_come_back_with_table_operator_values_and_line():
    found = literals('''let clicks = UrlClickEvents | where ActionType in ("ClickAllowed", "UrlClickEvent");
DeviceEvents
| where Timestamp > ago(1d)
| where ActionType == "AntivirusDetection" or ActionType =~ "powershellcommand"
| where ActionType != 'NotThis' ''')
    assert found == [
        {"column": "ActionType", "table": "UrlClickEvents", "op": "in", "values": ["ClickAllowed", "UrlClickEvent"], "line": 1},
        {"column": "ActionType", "table": "DeviceEvents", "op": "==", "values": ["AntivirusDetection"], "line": 4},
        {"column": "ActionType", "table": "DeviceEvents", "op": "=~", "values": ["powershellcommand"], "line": 4},
        {"column": "ActionType", "table": "DeviceEvents", "op": "!=", "values": ["NotThis"], "line": 5}]


@real
def test_real_values_held_in_a_let_are_followed_to_their_definition():
    found = literals('''let acts = dynamic(["PowerShellCommand", "Made Up"]);
let one = "ProcessCreated";
DeviceEvents | where ActionType in~ (acts)
| join kind=inner (DeviceProcessEvents | where ActionType == one) on DeviceId''')
    assert [(u["table"], u["op"], u["values"]) for u in found] == [
        ("DeviceEvents", "in~", ["PowerShellCommand", "Made Up"]), ("DeviceProcessEvents", "==", ["ProcessCreated"])]


@real
def test_real_only_exact_comparisons_of_the_table_s_own_column_are_reported():
    found = literals('''DeviceEvents
| where ActionType has "Asr" and ActionType startswith "Antivirus"     // ActionType == "InAComment"
| where FileName == "ActionType == \\"InAString\\""
| where ActionType == strcat("Built", "Up")
| extend ActionType = "Renamed"
| where ActionType == "Renamed"''')
    assert found == []


@real
def test_real_a_comparison_after_a_union_has_no_single_table_and_says_so():
    out = kqlparse.Parser().check('''union DeviceEvents, DeviceProcessEvents | where ActionType == "ProcessCreated"''', ACTS)
    assert [(u["table"], u["values"]) for u in out["literals"]] == [(None, ["ProcessCreated"])]
    assert sorted(out["tables"]) == ["DeviceEvents", "DeviceProcessEvents"]


@real
def test_real_the_tables_a_query_reads_are_listed():
    out = kqlparse.Parser().check("let p = DeviceProcessEvents | take 1; EntraIdSignInEvents | take 1 | union (p)", ACTS)
    assert sorted(out["tables"]) == ["DeviceProcessEvents", "EntraIdSignInEvents"]



# --- what the detection kit asks the parser: operators, time windows, and a comment-free copy

RULE = '''// what this catches
let lookback = 1d;   // tune me
let terms = dynamic(["http://", "a//b"]);
let shells = DeviceProcessEvents
| where Timestamp > ago(lookback) // recent only
| where FileName in~ ("cmd.exe") and ProcessCommandLine has_any (terms)
| summarize arg_max(Timestamp, ReportId) by DeviceId;
DeviceEvents
| where Timestamp between (ago(12h) .. now())
| join kind=inner (shells) on DeviceId
| project Timestamp, DeviceId, ReportId
// the end'''


@real
def test_real_the_operators_a_query_uses_are_listed_once_each():
    out = kqlparse.Parser().check(RULE, ACTS)
    assert out["errors"] == []
    assert out["operators"] == ["where", "summarize", "join", "project"]


@real
def test_real_externaldata_and_union_count_as_operators():
    out = kqlparse.Parser().check('union DeviceEvents, DeviceProcessEvents | take 1', ACTS)
    assert out["operators"] == ["union", "take"]
    out = kqlparse.Parser().check('externaldata(x: string)[@"https://example.invalid/a.csv"] | take 1', ACTS)
    assert "externaldata" in out["operators"]


@real
def test_real_time_windows_on_the_event_time_are_reported_in_seconds_through_a_let():
    out = kqlparse.Parser().check(RULE, ACTS)
    assert [(w["column"], w["seconds"], w["line"]) for w in out["windows"]] == [("Timestamp", 86400, 5),
                                                                              ("Timestamp", 43200, 9)]


@real
def test_real_ago_on_another_column_is_not_a_window_on_the_event_time():
    out = kqlparse.Parser().check('DeviceProcessEvents | summarize First = min(Timestamp) by DeviceId '
                                  '| where First > ago(2d)', ACTS)
    assert out["windows"] == []


@real
def test_real_the_comment_free_copy_drops_comments_and_keeps_slashes_inside_strings():
    out = kqlparse.Parser().check(RULE, ACTS)
    assert out["comments"] == 4
    bare = out["bare"]
    assert "//" not in bare.replace('"http://"', "").replace('"a//b"', "")
    assert 'dynamic(["http://", "a//b"])' in bare
    assert bare.strip().splitlines()[0] == "let lookback = 1d;"
    assert "| where Timestamp > ago(lookback)\n| where FileName" in bare
    assert all(line.strip() and line == line.rstrip() for line in bare.strip().splitlines())
    again = kqlparse.Parser().check(bare, ACTS)
    assert (again["errors"], again["columns"], again["comments"]) == ([], out["columns"], 0)


@real
def test_real_a_query_without_comments_is_its_own_comment_free_copy():
    kql = "DeviceEvents\n\n| take 1"
    out = kqlparse.Parser().check(kql, ACTS)
    assert (out["comments"], out["bare"]) == (0, kql)


# --- the logic check (huntagent/logic.py) asks the bound tree what a text search cannot tell apart:
#     which column a list is compared with, whether an exclusion is by name alone, a threshold on an
#     estimate, and a threshold on a count taken in fixed time bins

LOGIC = dict(ACTS,
             DeviceProcessEvents=dict(ACTS["DeviceProcessEvents"], SHA256="string", InitiatingProcessSHA256="string",
                                      InitiatingProcessFileName="string", InitiatingProcessFolderPath="string",
                                      FolderPath="string", AccountName="string"),
             DeviceNetworkEvents={"Timestamp": "datetime", "DeviceId": "string", "RemoteUrl": "string",
                                  "InitiatingProcessFileName": "string", "InitiatingProcessFolderPath": "string"})


def logic(kql):
    out = kqlparse.Parser().check(kql, LOGIC)
    assert out is not None and out["errors"] == [], out
    return out["logic"]


def compared(kql):
    return [(c["column"], c["table"], c["op"], c["negated"], c["anchored"]) for c in logic(kql)["comparisons"]]


@real
def test_real_a_list_comparison_names_its_column_table_operator_and_values():
    found = logic('''let iocs = dynamic(["aa11", "bb22"]);
DeviceProcessEvents
| where SHA256 in (iocs) or InitiatingProcessSHA256 in~ (iocs)
| where FileName =~ "x.exe"''')["comparisons"]
    assert [(c["column"], c["table"], c["op"], c["values"], c["line"]) for c in found] == [
        ("SHA256", "DeviceProcessEvents", "in", ["aa11", "bb22"], 3),
        ("InitiatingProcessSHA256", "DeviceProcessEvents", "in~", ["aa11", "bb22"], 3),
        ("FileName", "DeviceProcessEvents", "=~", ["x.exe"], 4)]
    assert not any(c["negated"] for c in found)


@real
def test_real_has_any_and_a_column_wrapped_in_tolower_are_comparisons_too():
    assert compared('''let bad = dynamic(["evil.example", "worse.example"]);
DeviceNetworkEvents | where RemoteUrl has_any (bad) or tolower(RemoteUrl) contains "x.example"''') == [
        ("RemoteUrl", "DeviceNetworkEvents", "has_any", False, False),
        ("RemoteUrl", "DeviceNetworkEvents", "contains", False, False)]


@real
def test_real_an_exclusion_by_file_name_alone_is_negated_and_not_anchored():
    assert compared('''let allow = dynamic(["chrome.exe", "msmpeng.exe"]);
DeviceProcessEvents
| where InitiatingProcessFileName !in~ (allow)
| where not(FileName in~ (allow))''') == [
        ("InitiatingProcessFileName", "DeviceProcessEvents", "!in~", True, False),
        ("FileName", "DeviceProcessEvents", "in~", True, False)]


@real
def test_real_an_exclusion_tied_to_a_folder_is_anchored():
    assert compared(r'''let allow = dynamic(["chrome.exe"]);
DeviceProcessEvents
| where not(InitiatingProcessFileName in~ (allow) and InitiatingProcessFolderPath startswith @"c:\program files\")
| where FileName !in~ (allow) or FolderPath !startswith @"c:\program files\"''')[::2] == [
        ("InitiatingProcessFileName", "DeviceProcessEvents", "in~", True, True),
        ("FileName", "DeviceProcessEvents", "!in~", True, True)]


@real
def test_real_two_exclusions_joined_by_and_are_each_by_name_alone():
    # kept only when the name is off the list AND the path is elsewhere: a listed name is dropped wherever it runs
    found = compared(r'''DeviceProcessEvents
| where FileName !in~ ("chrome.exe") and FolderPath !startswith @"c:\windows\"''')
    assert found[0] == ("FileName", "DeviceProcessEvents", "!in~", True, False)


@real
def test_real_a_double_negative_is_not_an_exclusion():
    assert compared('DeviceProcessEvents | where not(FileName !in~ ("a.exe"))') == [
        ("FileName", "DeviceProcessEvents", "!in~", False, False)]


@real
def test_real_a_threshold_on_a_dcount_is_reported_with_the_name_it_was_given():
    found = logic('''let minSignals = 2;
DeviceProcessEvents
| summarize SignalCount = dcount(FileName), Hosts = dcountif(DeviceId, FileName != ""), N = count() by AccountName
| where SignalCount >= minSignals or N > 5
| where Hosts < 3''')["approx"]
    assert [(a["name"], a["fn"], a["line"]) for a in found] == [("SignalCount", "dcount", 4), ("Hosts", "dcountif", 5)]


@real
def test_real_a_dcount_that_is_only_shown_is_not_a_threshold():
    assert logic('DeviceProcessEvents | summarize Hosts = dcount(DeviceId) by FileName | sort by Hosts desc')["approx"] == []


@real
def test_real_a_threshold_on_a_count_taken_in_fixed_time_bins_is_reported():
    found = logic('''DeviceProcessEvents
| summarize Signals = make_set(FileName), N = count() by DeviceId, HourBin = bin(Timestamp, 1h)
| extend SignalCount = array_length(Signals)
| where N >= 2''')["binned"]
    assert [(b["span"], b["names"], b["limits"], b["line"]) for b in found] == [("1h", ["N"], [2], 2)]


@real
def test_real_a_threshold_on_a_value_computed_from_a_binned_aggregate_is_reported():
    found = logic('''let minSignals = 2;
DeviceProcessEvents
| summarize Signals = make_set(FileName) by DeviceId, bin(Timestamp, 30m)
| extend SignalCount = array_length(Signals)
| where SignalCount >= minSignals''')["binned"]
    assert [(b["span"], b["names"], b["limits"]) for b in found] == [("30m", ["SignalCount"], [2])]


@real
def test_real_bins_used_only_to_chart_or_dedupe_are_not_reported():
    assert logic('''DeviceProcessEvents
| summarize N = count() by DeviceId, bin(Timestamp, 1d)
| sort by N desc''')["binned"] == []
    assert logic('''DeviceProcessEvents
| summarize N = count() by DeviceId, FileName
| where N > 3''')["binned"] == []
