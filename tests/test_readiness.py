"""The readiness check: is a nominated query fit to be a Defender custom detection rule?
Each test hands it the facts the parser would report about a query, so none needs the parser."""
from huntagent import readiness


def parsed(columns=("Timestamp", "ReportId", "DeviceId", "DeviceName"), tables=("DeviceProcessEvents",),
           operators=("where", "project"), windows=(), errors=()):
    return {"errors": list(errors), "columns": list(columns), "tables": list(tables),
            "operators": list(operators), "windows": [{"column": "Timestamp", "seconds": s, "line": 2} for s in windows]}


def nom(frequency="24h", kql="DeviceProcessEvents | take 1", severity="high", title="Shell from a server process",
        description="A server process started a shell."):
    return {"name": "Server Process Spawning Shell", "severity": severity,
            "attack": [{"id": "T1505.003", "name": "Web Shell"}, {"id": "T1059", "name": "Interpreter"}],
            "starter_query": {"kql": kql},
            "rule": {"frequency": frequency, "tactic": "Persistence", "techniques": ["T1505.003"],
                     "alert_title": title, "alert_description": description,
                     "recommended_actions": ["Isolate the device.", "Read the parent command line."]}}


def item(verdict, key):
    return next(i for i in verdict["items"] if i["key"] == key)


def failed(verdict):
    return [i["key"] for i in verdict["items"] if i["ok"] is False]


def test_a_query_that_returns_what_a_rule_needs_is_ready():
    v = readiness.check(nom(), parsed(windows=[86400]))
    assert v["checked"] and v["ready"] and failed(v) == []
    assert item(v, "frequency")["text"] == "looks back 1 day, inside the 30 days a rule that runs every 24 hours sees"


def test_missing_timestamp_reportid_and_deviceid_are_each_named():
    v = readiness.check(nom(), parsed(columns=["DeviceName", "Cmds"]))
    assert not v["ready"]
    assert failed(v) == ["timestamp", "reportid", "deviceid"]
    assert "ReportId" in item(v, "reportid")["text"]


def test_deviceid_is_only_asked_of_queries_that_read_endpoint_tables():
    v = readiness.check(nom(), parsed(columns=["Timestamp", "ReportId", "AccountUpn"], tables=["EntraIdSignInEvents"]))
    assert v["ready"]
    assert "deviceid" not in [i["key"] for i in v["items"]]


def test_the_columns_the_wizard_can_map_are_listed_by_entity_type():
    v = readiness.check(nom(), parsed(columns=["Timestamp", "ReportId", "DeviceId", "DeviceName", "AccountSid",
                                               "RecipientEmailAddress", "FileName"]))
    assert v["assets"] == [{"type": "Device", "columns": ["DeviceId", "DeviceName"]},
                           {"type": "Mailbox", "columns": ["RecipientEmailAddress"]},
                           {"type": "User", "columns": ["AccountSid"]}]


def test_no_mappable_column_fails_the_impacted_asset_item():
    v = readiness.check(nom(), parsed(columns=["Timestamp", "ReportId", "FileName"], tables=["EmailEvents"]))
    assert failed(v) == ["asset"] and v["assets"] == []


def test_a_lookback_longer_than_the_schedule_sees_fails():
    v = readiness.check(nom("12h"), parsed(windows=[7 * 86400]))
    assert failed(v) == ["frequency"]
    assert item(v, "frequency")["text"] == ("looks back 7 days, but a rule that runs every 12 hours only sees "
                                            "the last 48 hours")


def test_a_lookback_shorter_than_the_schedule_s_period_fails():
    v = readiness.check(nom("24h"), parsed(windows=[3600]))
    assert failed(v) == ["frequency"]
    assert "only looks at the last 1 hour" in item(v, "frequency")["text"]


def test_the_longest_time_filter_is_the_one_measured():
    v = readiness.check(nom("3h"), parsed(windows=[3 * 3600, 12 * 3600]))
    assert v["ready"] and v["window"] == 12 * 3600


def test_no_time_filter_is_fine_and_says_what_each_run_covers():
    v = readiness.check(nom("1h"), parsed())
    assert item(v, "frequency") == {"key": "frequency", "ok": True, "fix": True,
                                    "text": "has no Timestamp filter: each run covers the 4 hours a rule that runs "
                                            "every hour sees"}
    assert "timestamp_filter" not in [i["key"] for i in v["items"]]


def test_a_timestamp_filter_carries_microsofts_advice_as_a_note_not_a_failure():
    v = readiness.check(nom(), parsed(windows=[86400]))
    note = item(v, "timestamp_filter")
    assert note["ok"] is None and "Microsoft advises against" in note["text"] and v["ready"]


def test_a_time_filter_that_cannot_be_sized_is_a_note():
    v = readiness.check(nom(), {**parsed(), "windows": [{"column": "Timestamp", "seconds": None, "line": 3}]})
    assert item(v, "frequency")["ok"] is None and v["ready"]


def test_continuous_eligibility_is_worked_out_and_explained():
    v = readiness.check(nom(), parsed(tables=["DeviceProcessEvents", "DeviceFileEvents"],
                                      operators=["where", "summarize", "join", "project"]))
    assert v["continuous"] == {"eligible": False, "why": ["reads 2 tables", "uses summarize, join"]}
    assert item(v, "continuous")["ok"] is None
    v = readiness.check(nom(), parsed(tables=["EntraIdSignInEvents"], columns=["Timestamp", "ReportId", "AccountUpn"]))
    assert v["continuous"]["why"] == ["EntraIdSignInEvents is not on Microsoft's list of tables for Continuous rules"]
    v = readiness.check(nom(), parsed())
    assert v["continuous"] == {"eligible": True, "why": []}


def test_a_rule_proposed_as_continuous_that_does_not_qualify_fails():
    v = readiness.check(nom("continuous"), parsed(operators=["where", "join"]))
    assert failed(v) == ["frequency"] and "does not qualify" in item(v, "frequency")["text"]
    assert readiness.check(nom("continuous"), parsed())["ready"]


def test_an_unknown_frequency_or_severity_fails():
    assert failed(readiness.check(nom("weekly"), parsed())) == ["frequency"]
    assert failed(readiness.check(nom(severity="critical"), parsed())) == ["severity"]


def test_indicator_values_in_the_query_fail_but_internal_addresses_do_not():
    bad = nom(kql='DeviceNetworkEvents | where RemoteIP == "203.0.113.9" or RemoteUrl has "https://evil.example/x"')
    v = readiness.check(bad, parsed())
    assert failed(v) == ["indicators"] and "203.0.113.9" in item(v, "indicators")["text"]
    ok = nom(kql='DeviceNetworkEvents | where RemoteIP == "169.254.169.254" | where Cmd has_any ("http://", "https://")')
    assert readiness.check(ok, parsed())["ready"]


def test_alert_text_may_only_name_columns_the_query_returns_and_three_at_most():
    v = readiness.check(nom(title="Shell on {{DeviceName}} by {{AccountName}}"), parsed())
    assert failed(v) == ["alert_text"] and "{{AccountName}}" in item(v, "alert_text")["text"]
    many = "{{Timestamp}} {{ReportId}} {{DeviceId}} {{DeviceName}}"
    assert failed(readiness.check(nom(description=many), parsed())) == ["alert_text"]
    assert readiness.check(nom(title="Shell on {{DeviceName}}"), parsed())["ready"]


def test_problems_are_the_failures_a_rewrite_of_the_query_can_fix():
    n = nom("weekly", title="{{Nope}}")
    got = readiness.problems(n, parsed(columns=["DeviceName"]))
    assert got == {"rule readiness: does not return Timestamp", "rule readiness: does not return ReportId",
                   "rule readiness: reads Defender for Endpoint tables but does not return DeviceId"}


def test_without_the_parser_or_with_a_query_that_does_not_parse_nothing_is_claimed():
    v = readiness.check(nom(), None)
    assert v == {"checked": False, "why": "the query check had no parser to read the query's results with",
                 "items": [], "ready": False, "assets": [], "continuous": None, "window": None}
    v = readiness.check(nom(), parsed(errors=[{"code": "KS1", "message": "bad", "line": 1}]))
    assert not v["checked"] and "does not parse" in v["why"]
    assert readiness.problems(nom(), None) == set()


def test_a_nomination_without_rule_settings_is_not_checked():
    old = {"name": "x", "severity": "high", "starter_query": {"kql": "T"}}
    assert readiness.check(old, parsed())["checked"] is False


def test_fields_follow_the_wizard_order():
    n = nom()
    steps = readiness.fields(n, readiness.check(n, parsed(columns=["Timestamp", "ReportId", "DeviceId", "AccountSid"])))
    assert [s for s, _ in steps] == ["General", "Alert settings", "Impacted entities", "Automated actions", "Scope"]
    general, alert, entities = dict(steps[0][1]), dict(steps[1][1]), dict(steps[2][1])
    assert general == {"Detection name": "Server Process Spawning Shell", "Frequency": "Every 24 hours"}
    assert list(alert) == ["Alert title", "Severity", "Category", "Tactic", "Techniques", "Sub-techniques",
                           "Description", "Recommended actions"]
    assert alert["Severity"] == "High" and alert["Tactic"] == "Persistence"
    assert alert["Techniques"] == "T1505" and alert["Sub-techniques"] == "T1505.003 Web Shell"
    assert alert["Recommended actions"] == "1. Isolate the device. 2. Read the parent command line."
    assert entities == {"Device": "DeviceId", "User": "AccountSid"}


def test_the_sheet_as_plain_lines_leads_with_the_verdict_and_follows_the_wizard():
    n = nom()
    n["readiness"] = readiness.check(n, parsed(columns=["Timestamp", "DeviceId", "DeviceName"]))
    lines = readiness.sheet_lines(n)
    assert lines[0] == "Rule sheet, in the order of Defender's custom detection wizard"
    assert lines[1] == "Readiness: NOT rule-ready yet: does not return ReportId"
    assert "General" in lines and "  Detection name: Server Process Spawning Shell" in lines
    assert lines.index("  Frequency: Every 24 hours") < lines.index("Alert settings") < lines.index("Impacted entities")
    assert "  Device: DeviceId, DeviceName" in lines
    n["readiness"] = readiness.check(n, parsed())
    assert readiness.sheet_lines(n)[1] == "Readiness: meets what Microsoft documents for a custom detection rule"
    n["readiness"] = readiness.check(n, None)
    assert readiness.sheet_lines(n)[1].startswith("Readiness: not checked (the query check had no parser")
    assert readiness.sheet_lines({"name": "old"}) == []
