from huntagent import literals

DOCUMENTED = {"UrlClickEvents": ["ClickAllowed", "ClickBlocked", "ClickBlockedByTenantPolicy", "UrlErrorPage",
                                 "UrlScanInProgress"],
              "DeviceProcessEvents": ["OpenProcess", "ProcessCreated"],
              "IdentityDirectoryEvents": ["Account disabled", "Account enabled", "Device Account Created",
                                          "Group Membership changed", "Security Principal created",
                                          "Account Password changed", "SID-History changed", "Service creation"]}


def use(table, op, *values, line=3):
    return {"column": "ActionType", "table": table, "op": op, "values": list(values), "line": line}


def parsed(*uses, tables=()):
    return {"errors": [], "columns": [], "literals": list(uses), "tables": list(tables)}


def test_documented_values_raise_nothing():
    assert literals.unknown(parsed(use("UrlClickEvents", "in", "ClickAllowed", "ClickBlocked"),
                                   use("DeviceProcessEvents", "==", "ProcessCreated")), DOCUMENTED) == []


def test_an_invented_value_is_named_with_its_table_and_line():
    found = literals.unknown(parsed(use("UrlClickEvents", "in", "ClickAllowed", "UrlClickEvent", line=6)), DOCUMENTED)
    assert found == [{"value": "UrlClickEvent", "table": "UrlClickEvents", "line": 6,
                      "known": DOCUMENTED["UrlClickEvents"]}]


def test_a_value_from_another_table_s_list_does_not_count():
    found = literals.unknown(parsed(use("DeviceProcessEvents", "==", "ClickAllowed")), DOCUMENTED)
    assert [f["value"] for f in found] == ["ClickAllowed"]


def test_a_table_without_a_published_list_is_never_questioned():
    assert literals.unknown(parsed(use("CloudAppEvents", "==", "FileDownloaded")), DOCUMENTED) == []
    assert literals.unknown(parsed(use("UrlClickEvents", "==", "Nope")), {}) == []


def test_case_matters_for_the_case_sensitive_operators_only():
    assert literals.unknown(parsed(use("DeviceProcessEvents", "=~", "processcreated"),
                                   use("DeviceProcessEvents", "in~", "PROCESSCREATED")), DOCUMENTED) == []
    found = literals.unknown(parsed(use("DeviceProcessEvents", "==", "processcreated")), DOCUMENTED)
    assert [f["value"] for f in found] == ["processcreated"]           # == would never match "ProcessCreated"


def test_a_comparison_with_no_single_table_is_checked_against_every_listed_table_the_query_reads():
    after_union = use(None, "in", "ProcessCreated", "ClickAllowed", "Invented")
    found = literals.unknown(parsed(after_union, tables=["DeviceProcessEvents", "UrlClickEvents", "CloudAppEvents"]),
                             DOCUMENTED)
    assert [(f["value"], f["table"]) for f in found] == [("Invented", "DeviceProcessEvents, UrlClickEvents")]
    assert literals.unknown(parsed(after_union, tables=["CloudAppEvents"]), DOCUMENTED) == []


def test_the_same_value_used_twice_is_reported_once():
    found = literals.unknown(parsed(use("UrlClickEvents", "==", "Nope", line=2), use("UrlClickEvents", "in", "Nope", line=9)),
                             DOCUMENTED)
    assert [(f["value"], f["line"]) for f in found] == [("Nope", 2)]


def test_a_parser_answer_from_before_literals_existed_raises_nothing():
    assert literals.unknown({"errors": [], "columns": []}, DOCUMENTED) == []
    assert literals.unknown(None, DOCUMENTED) == []


def test_a_short_list_is_shown_whole_and_a_long_one_by_its_closest_values():
    short = literals.describe({"value": "UrlClickEvent", "table": "UrlClickEvents", "line": 6,
                               "known": DOCUMENTED["UrlClickEvents"]})
    assert short == ('ActionType "UrlClickEvent" is not a documented value for UrlClickEvents (documented: ClickAllowed, '
                     "ClickBlocked, ClickBlockedByTenantPolicy, UrlErrorPage, UrlScanInProgress)")
    long = literals.describe({"value": "Account Created", "table": "IdentityDirectoryEvents", "line": 9,
                              "known": DOCUMENTED["IdentityDirectoryEvents"]})
    assert long.startswith('ActionType "Account Created" is not a documented value for IdentityDirectoryEvents (closest: ')
    assert '"Device Account Created"' in long and "SID-History" not in long


def test_a_value_with_nothing_close_says_so_without_a_guess():
    out = literals.describe({"value": "Zzzz", "table": "IdentityDirectoryEvents", "line": 1,
                             "known": DOCUMENTED["IdentityDirectoryEvents"]})
    assert out == 'ActionType "Zzzz" is not a documented value for IdentityDirectoryEvents'
