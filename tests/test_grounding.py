import pytest

from huntagent import grounding as g

HAY = g.normalize("""
[R1] ClickFix lure drops Lumma | https://example-research.com/clickfix
  sample indicators: domain=evil-cdn[.]net; IPv4=203.0.113.77; FileHash-SHA256=""" + "a" * 64 + """
[K1] CVE-2026-41709 VMware ESX
""")
REG = {"R1": {"label": "x", "url": "u", "kind": "research"}, "K1": {"label": "k", "url": "u", "kind": "kev"}}
TABLES = {"DeviceProcessEvents", "EmailUrlInfo", "EntraIdSignInEvents"}


def hyp(**kw):
    base = {
        "title": "ClickFix paste-and-run",
        "hypothesis": "Users ran mshta from Run dialog after visiting 203.0.113.77",
        "why_today": "R1 reports a new ClickFix wave",
        "source_ids": ["R1"],
        "attack": [{"id": "T1204.004", "name": "Malicious Copy and Paste"}],
        "tables": ["DeviceProcessEvents"],
        "look_for": ["explorer.exe spawning mshta.exe with a URL argument"],
        "iocs": [{"type": "domain", "value": "evil-cdn.net", "context": "payload host"}],
        "false_positives": ["admin scripts"],
    }
    base.update(kw)
    return base


def test_normalize_refangs():
    assert g.normalize("hxxps://Evil[.]com/a") == "https://evil.com/a"
    assert g.normalize("1.2.3[.]4") == "1.2.3.4"
    assert g.normalize("evil(.)com") == "evil.com"


def test_clean_hypothesis_passes_untouched():
    h, issues = g.check_hypothesis(hyp(), HAY, REG, TABLES)
    assert issues == []
    assert h["iocs"][0]["value"] == "evil-cdn.net"
    assert "203.0.113.77" in h["hypothesis"]


def test_ungrounded_structured_ioc_dropped():
    h, issues = g.check_hypothesis(
        hyp(iocs=[{"type": "domain", "value": "evil-cdn.net", "context": ""},
                  {"type": "domain", "value": "made-up.example", "context": ""}]), HAY, REG, TABLES)
    assert [i["value"] for i in h["iocs"]] == ["evil-cdn.net"]
    assert any("made-up.example" in s for s in issues)


def test_defanged_output_ioc_still_grounded():
    h, issues = g.check_hypothesis(hyp(iocs=[{"type": "domain", "value": "evil-cdn[.]net", "context": ""}]),
                                   HAY, REG, TABLES)
    assert h["iocs"] and issues == []


def test_ungrounded_ip_in_free_text_redacted():
    h, issues = g.check_hypothesis(hyp(look_for=["beacons to 198.51.100.9 every 60s"]), HAY, REG, TABLES)
    assert "198.51.100.9" not in h["look_for"][0]
    assert g.REDACTED in h["look_for"][0]
    assert any("198.51.100.9" in s for s in issues)


def test_ungrounded_hash_and_cve_redacted_grounded_kept():
    fake = "b" * 64
    text = f"hash {fake} and real {'a' * 64}; CVE-2026-41709 vs CVE-2099-0001"
    h, issues = g.check_hypothesis(hyp(hypothesis=text), HAY, REG, TABLES)
    assert fake not in h["hypothesis"] and "a" * 64 in h["hypothesis"]
    assert "CVE-2026-41709" in h["hypothesis"] and "CVE-2099-0001" not in h["hypothesis"]
    assert len(issues) == 2


def test_filenames_are_not_treated_as_iocs():
    # powershell.exe / rundll32.dll look like domains to a naive regex
    h, issues = g.check_hypothesis(hyp(look_for=["powershell.exe loading comsvcs.dll"]), HAY, REG, TABLES)
    assert issues == [] and "powershell.exe" in h["look_for"][0]


def test_unknown_source_ids_dropped_and_uncited_flagged():
    h, issues = g.check_hypothesis(hyp(source_ids=["R9", "Z1"]), HAY, REG, TABLES)
    assert h["source_ids"] == []
    assert h["uncited"] is True
    assert issues


def test_unknown_table_flagged_not_dropped():
    h, issues = g.check_hypothesis(hyp(tables=["DeviceProcessEvents", "SigninLogs"]), HAY, REG, TABLES)
    assert h["tables"] == ["DeviceProcessEvents"]
    assert h["unknown_tables"] == ["SigninLogs"]
    assert any("SigninLogs" in s for s in issues)


def test_malformed_attack_id_dropped():
    h, _ = g.check_hypothesis(hyp(attack=[{"id": "T1204.004", "name": "a"}, {"id": "TA0001x", "name": "b"}]),
                              HAY, REG, TABLES)
    assert [a["id"] for a in h["attack"]] == ["T1204.004"]


# --- boundary-aware matching (audit #4): substring hits must not count as grounded

BOUNDARY_HAY = g.normalize("ip 203.0.113.77:443 and sha256 " + "c" * 64 + " seen at sub.evil-zone.com. end")


def test_md5_inside_grounded_sha256_is_not_grounded():
    assert not g._grounded("c" * 32, BOUNDARY_HAY)
    assert g._grounded("c" * 64, BOUNDARY_HAY)


def test_ip_prefix_is_not_grounded():
    assert not g._grounded("203.0.113.7", BOUNDARY_HAY)
    assert g._grounded("203.0.113.77", BOUNDARY_HAY)   # followed by :port is fine


def test_parent_domain_of_grounded_subdomain_is_not_grounded():
    assert not g._grounded("evil-zone.com", BOUNDARY_HAY)
    assert g._grounded("sub.evil-zone.com", BOUNDARY_HAY)  # sentence-final period is fine


# --- starter KQL query checks

KQL_OK = """let lookback = 7d;
let iocs = dynamic(["evil-cdn.net", "203.0.113.77"]);
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where RemoteUrl has_any (iocs) or RemoteIP in (iocs)
| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteUrl, RemoteIP"""


def sq(kql, **kw):
    return dict({"kql": kql, "why_this_query": "w", "logic": ["l"], "tuning": ["t"]}, **kw)


def test_clean_query_passes():
    h, issues = g.check_hypothesis(hyp(starter_query=sq(KQL_OK)), HAY, REG, TABLES | {"DeviceNetworkEvents"})
    assert issues == [] and h["starter_query"]["kql"] == KQL_OK
    assert h["starter_query"]["warnings"] == []


def test_ungrounded_ioc_in_query_replaced_with_parseable_token():
    kql = KQL_OK.replace("203.0.113.77", "198.51.100.9")
    h, issues = g.check_hypothesis(hyp(starter_query=sq(kql)), HAY, REG, TABLES | {"DeviceNetworkEvents"})
    q = h["starter_query"]["kql"]
    assert "198.51.100.9" not in q and f'"{g.KQL_REDACTED}"' in q
    assert any("198.51.100.9" in i for i in issues)


def test_sentinel_table_in_query_flagged():
    kql = "SigninLogs\n| where TimeGenerated > ago(1d)\n| join (AuditLogs) on CorrelationId"
    h, _ = g.check_hypothesis(hyp(starter_query=sq(kql)), HAY, REG, TABLES)
    w = " ".join(h["starter_query"]["warnings"])
    assert "SigninLogs" in w and "AuditLogs" in w


def test_known_defender_tables_not_flagged_even_with_columns_that_look_tabley():
    kql = "DeviceProcessEvents\n| where ProcessVersionInfoCompanyName != 'Microsoft'\n| join kind=inner (DeviceNetworkEvents) on DeviceId"
    h, _ = g.check_hypothesis(hyp(starter_query=sq(kql)), HAY, REG, TABLES | {"DeviceNetworkEvents"})
    assert h["starter_query"]["warnings"] == []


def test_lint_unbalanced_and_search_star_and_long_lookback():
    kql = "search *\n| where Timestamp > ago(90d)\n| where (x == 'a'"
    h, _ = g.check_hypothesis(hyp(starter_query=sq(kql)), HAY, REG, TABLES)
    w = " ".join(h["starter_query"]["warnings"])
    assert "unbalanced" in w and "search *" in w and "30 days" in w


def test_explanation_fields_scrubbed_too():
    h, issues = g.check_hypothesis(hyp(starter_query=sq(KQL_OK, logic=["joins to 198.51.100.9"])),
                                   HAY, REG, TABLES | {"DeviceNetworkEvents"})
    assert "198.51.100.9" not in h["starter_query"]["logic"][0] and issues


# --- column validation against the documented schema (config/defender_columns.json)

COLS = {"EntraIdSignInEvents": ["Timestamp", "EndpointCall", "ErrorCode", "AccountUpn", "IPAddress", "Application"],
        "UrlClickEvents": ["Timestamp", "AccountUpn", "Url"]}
T2 = {"EntraIdSignInEvents", "UrlClickEvents", "DeviceProcessEvents"}


def cols_warn(kql, columns=COLS, tables=T2):
    return [w for w in g.lint_kql(kql, tables, columns) if "column" in w]


def test_documented_columns_pass_with_aliases_lets_and_join_suffix():
    kql = """let lookback = 7d;
let Clicks = UrlClickEvents | where Timestamp > ago(lookback) | project ClickTime = Timestamp, AccountUpn, Url;
EntraIdSignInEvents
| where Timestamp > ago(lookback) and EndpointCall has "Cmsi:Cmsi" and ErrorCode == 0
| join kind=leftouter Clicks on AccountUpn
| extend Gap = datetime_diff('minute', Timestamp, ClickTime)
| summarize Hits = count(), Upns = make_set(AccountUpn1) by IPAddress, Application, Gap"""
    assert cols_warn(kql) == []


def test_invented_column_flagged():
    kql = "EntraIdSignInEvents\n| where DeviceCodeFlow == true and AuthMethodDetail has 'x'\n| project Timestamp"
    w = " ".join(cols_warn(kql))
    assert "DeviceCodeFlow" in w and "AuthMethodDetail" in w


def test_column_check_skipped_when_a_table_has_no_schema():
    # DeviceProcessEvents isn't in COLS: can't judge, so don't guess
    kql = "DeviceProcessEvents\n| where MadeUpColumn == 1"
    assert cols_warn(kql) == []


def test_no_column_data_at_all_is_fine():
    assert cols_warn("EntraIdSignInEvents | where Whatever == 1", columns={}) == []


# --- KQL string literals: verbatim @"..." strings and query-defined names
# (regressions from 8 weeks of briefs: 21 of 26 shipped lint warnings were false)

DPE_COLS = {"DeviceProcessEvents": ["Timestamp", "DeviceId", "DeviceName", "FileName", "FolderPath",
                                    "ProcessCommandLine", "InitiatingProcessFileName"]}
DPE = {"DeviceProcessEvents"}


def test_verbatim_string_backslash_is_literal_not_an_escape():
    kql = r'''let userPaths = dynamic([@"\Users\", @"\ProgramData\", @"\Windows\Temp\"]);
DeviceProcessEvents
| where FolderPath has_any (userPaths) and FolderPath !has @"\node_modules\"
| where not(FolderPath startswith @"C:\Windows\")
| project Timestamp, DeviceName, FileName, FolderPath'''
    assert g.lint_kql(kql, DPE, DPE_COLS) == []


def test_doubled_quote_is_the_escape_inside_a_verbatim_string():
    kql = 'DeviceProcessEvents\n| where ProcessCommandLine has @"run ""C:\\Temp\\a.exe"" \\"\n| project Timestamp'
    assert g.lint_kql(kql, DPE, DPE_COLS) == []


def test_single_quoted_verbatim_string():
    kql = "DeviceProcessEvents\n| where FolderPath has @'\\AppData\\'\n| project Timestamp, FolderPath"
    assert g.lint_kql(kql, DPE, DPE_COLS) == []


def test_backslash_quote_inside_verbatim_string_is_a_real_error():
    # shipped unflagged on 2026-10-29: \" does not escape inside @"...", so the string ends early
    kql = 'DeviceProcessEvents\n| where ProcessCommandLine matches regex @"https?://[^\\s\\"\']+\\.(msi|ps1)"'
    assert "unbalanced quotes" in g.lint_kql(kql, DPE, DPE_COLS)


def test_regular_string_backslash_escapes_still_work():
    kql = ('DeviceProcessEvents\n| where FolderPath startswith "C:\\\\Users\\\\" '
           'and ProcessCommandLine has "say \\"hi\\""\n| project Timestamp')
    assert g.lint_kql(kql, DPE, DPE_COLS) == []


def test_projected_alias_shaped_like_a_table_name_is_not_flagged():
    kql = '''DeviceProcessEvents
| project RmmTime = Timestamp, DeviceId, RmmEvidence = strcat(FileName, " <- ", InitiatingProcessFileName)
| summarize Followups = make_set(RmmEvidence, 10) by DeviceId'''
    assert g.lint_kql(kql, DPE, DPE_COLS) == []


# --- non-routable addresses are part of the behavior being hunted, not IOCs

def test_non_routable_addresses_are_never_redacted():
    kql = ('DeviceNetworkEvents\n| where RemoteIP in ("169.254.169.254", "127.0.0.1", "10.0.0.10", "192.168.1.5")\n'
           '| project Timestamp, DeviceName, RemoteIP')
    h, issues = g.check_hypothesis(
        hyp(look_for=["python.exe reaching the metadata service at 169.254.169.254, or a 127.0.0.1 proxy"],
            starter_query=sq(kql)), HAY, REG, TABLES | {"DeviceNetworkEvents"})
    assert issues == []
    assert h["starter_query"]["kql"] == kql
    assert "169.254.169.254" in h["look_for"][0] and "127.0.0.1" in h["look_for"][0]


def test_defanged_non_routable_address_is_not_redacted():
    h, issues = g.check_hypothesis(hyp(look_for=["calls to 169[.]254[.]169[.]254"]), HAY, REG, TABLES)
    assert issues == [] and g.REDACTED not in h["look_for"][0]


def test_structured_ioc_list_still_requires_the_bundle_even_for_internal_addresses():
    h, issues = g.check_hypothesis(hyp(iocs=[{"type": "ipv4", "value": "10.0.0.10", "context": "c2"}]),
                                   HAY, REG, TABLES)
    assert h["iocs"] == [] and issues


def test_cited_sources_are_resolved_onto_the_hypothesis_for_the_library():
    reg = {"R1": {"label": "Blog: ClickFix wave", "url": "https://example-research.com/clickfix", "kind": "research"}}
    h, _ = g.check_hypothesis(hyp(source_ids=["R1", "R99"]), HAY, reg, TABLES)
    assert h["sources"] == [{"id": "R1", "label": "Blog: ClickFix wave", "url": "https://example-research.com/clickfix"}]


# --- review 2026-12-23

def test_problems_lists_each_flagged_thing_separately():
    cols = {"EntraIdSignInEvents": ["Timestamp", "ErrorCode", "AccountUpn"]}
    kql = "EntraIdSignInEvents\n| where (ResultType == 0\n| project Timestamp, AppDisplayName"
    assert g.problems(kql, TABLES, cols) == {"unbalanced ()", "unknown column ResultType",
                                             "unknown column AppDisplayName"}
    assert g.problems("SigninLogs | take 1", TABLES, cols) == {"not a Defender table: SigninLogs"}
    assert g.problems("EntraIdSignInEvents | take 1", TABLES, cols) == set()


def test_url_on_an_internal_address_is_left_alone():
    sq = {"kql": 'DeviceNetworkEvents\n| where RemoteUrl has "http://169.254.169.254/latest/meta-data"',
          "why_this_query": "The stealer talks to a proxy on http://127.0.0.1:8080/ and http://localhost:3000/api.",
          "logic": [], "tuning": []}
    issues = []
    out = g.check_query(sq, HAY, issues, TABLES | {"DeviceNetworkEvents"})
    assert "http://169.254.169.254/latest/meta-data" in out["kql"]
    assert "http://127.0.0.1:8080/" in out["why_this_query"] and "http://localhost:3000/api" in out["why_this_query"]
    assert issues == []


def test_url_that_only_looks_internal_is_still_removed():
    for url in ("http://169.254.169.254.evil-host.net/x", "http://127.0.0.1@evil-host.net/x",
                "http://localhost.evil-host.net/", "http://45.9.148.3/latest/meta-data"):
        issues = []
        assert "evil-host" not in g._scrub(f"fetch {url} now", HAY, issues) and issues, url
        assert "45.9.148.3" not in g._scrub(f"fetch {url} now", HAY, [])


# --- 3.0: Microsoft's KQL parser decides when it is installed (huntagent/kqlparse.py); the text lint is the fallback

TYPED = {"DeviceProcessEvents": {"Timestamp": "datetime", "FileName": "string", "DeviceName": "string"},
         "EntraIdSignInEvents": {"Timestamp": "datetime", "AccountUpn": "string"}}
PARSED_BAD = {"errors": [{"code": "KS142", "line": 3,
                          "message": "The name 'ISP' does not refer to any known column, table, variable or function."},
                         {"code": "KS142", "line": 7,
                          "message": "The name 'ISP' does not refer to any known column, table, variable or function."}],
              "columns": ["Timestamp"]}


def parser(monkeypatch, answer):
    asked = []
    monkeypatch.setattr(g.kqlparse, "check", lambda kql, columns: (asked.append(kql), answer)[1])
    return asked


def test_the_parser_reports_each_error_with_its_line(monkeypatch):
    parser(monkeypatch, PARSED_BAD)
    assert g.lint_kql("EntraIdSignInEvents | take 1", set(TYPED), TYPED) == [
        "line 3: The name 'ISP' does not refer to any known column, table, variable or function.",
        "line 7: The name 'ISP' does not refer to any known column, table, variable or function."]


def test_a_query_the_parser_accepts_has_no_warnings_even_where_the_text_lint_would_guess(monkeypatch):
    asked = parser(monkeypatch, {"errors": [], "columns": ["Timestamp"]})
    kql = "DeviceProcessEvents | extend SomethingEvents = 1 | project Timestamp"    # the text lint reads a table name here
    assert g.lint_kql(kql, set(TYPED), TYPED) == []
    assert asked == [kql]


def test_advice_the_parser_has_no_opinion_on_is_still_given(monkeypatch):
    parser(monkeypatch, {"errors": [], "columns": []})
    w = g.lint_kql("DeviceProcessEvents | where Timestamp > ago(90d)", set(TYPED), TYPED)
    assert len(w) == 1 and "30 days" in w[0]
    assert any("search *" in x for x in g.lint_kql("search * | take 1", set(TYPED), TYPED))


def test_a_long_list_of_parser_errors_is_cut_for_the_reader_and_counted(monkeypatch):
    many = {"errors": [{"code": "KS142", "line": n, "message": f"The name 'C{n}' does not exist."} for n in range(1, 10)],
            "columns": None}
    parser(monkeypatch, many)
    w = g.lint_kql("DeviceProcessEvents | take 1", set(TYPED), TYPED)
    assert len(w) == 7 and w[-1] == "and 3 more errors"
    assert len(g.problems("DeviceProcessEvents | take 1", set(TYPED), TYPED)) == 9      # repair compares all of them


def test_problems_from_the_parser_carry_no_line_number_so_a_moved_line_is_the_same_problem(monkeypatch):
    parser(monkeypatch, PARSED_BAD)
    assert g.problems("EntraIdSignInEvents | take 1", set(TYPED), TYPED) == {
        "The name 'ISP' does not refer to any known column, table, variable or function."}


def test_without_the_parser_the_text_lint_still_reads_a_typed_schema(monkeypatch):
    parser(monkeypatch, None)
    w = g.lint_kql("DeviceProcessEvents | where Whatever == 1", set(TYPED), TYPED)
    assert len(w) == 1 and "Whatever" in w[0]


def test_check_query_records_which_check_looked_at_the_query(monkeypatch):
    parser(monkeypatch, {"errors": [], "columns": ["Timestamp"]})
    assert g.check_query({"kql": "DeviceProcessEvents | take 1"}, "", [], set(TYPED), TYPED)["check"] == "parser"
    parser(monkeypatch, None)
    assert g.check_query({"kql": "DeviceProcessEvents | take 1"}, "", [], set(TYPED), TYPED)["check"] == "text"


def test_an_empty_query_never_reaches_the_parser(monkeypatch):
    asked = parser(monkeypatch, PARSED_BAD)
    assert g.lint_kql("  ", set(TYPED), TYPED) == ["no query was produced"]
    assert asked == []


# --- 3.0 stage 2: a query the parser accepts is run on a local Kusto engine when one is up (huntagent/kusto.py)

CLEAN = {"errors": [], "columns": ["Timestamp"]}
RAN = {"error": None, "columns": ["Timestamp"]}
BAD_REGEX = {"error": "Relop semantic error: SEM0420: Regex pattern is ill-formed: ([", "columns": None}


def engine(monkeypatch, answer):
    asked = []
    monkeypatch.setattr(g.kusto, "run", lambda kql: (asked.append(kql), answer)[1])
    return asked


def test_a_query_the_parser_accepts_is_run_and_the_stage_it_reached_is_recorded(monkeypatch):
    parser(monkeypatch, CLEAN)
    asked = engine(monkeypatch, RAN)
    assert g.inspect("DeviceProcessEvents | take 1", set(TYPED), TYPED) == {
        "check": "engine", "rejected": False, "warnings": [], "problems": set(), "logic_check": [], "reads": []}
    assert asked == ["DeviceProcessEvents | take 1"]


def test_what_the_engine_rejects_is_reported_in_the_engine_s_words(monkeypatch):
    parser(monkeypatch, CLEAN)
    engine(monkeypatch, BAD_REGEX)
    assert g.inspect("DeviceProcessEvents | take 1", set(TYPED), TYPED) == {
        "check": "engine", "rejected": True, "warnings": [BAD_REGEX["error"]], "problems": {BAD_REGEX["error"]},
        "logic_check": [], "reads": []}


def test_a_query_the_parser_rejects_is_not_run(monkeypatch):
    parser(monkeypatch, PARSED_BAD)
    asked = engine(monkeypatch, RAN)
    verdict = g.inspect("EntraIdSignInEvents | take 1", set(TYPED), TYPED)
    assert verdict["check"] == "parser" and verdict["rejected"] is True and asked == []


def test_without_an_engine_the_parser_s_verdict_stands(monkeypatch):
    parser(monkeypatch, CLEAN)
    engine(monkeypatch, None)
    assert g.inspect("DeviceProcessEvents | take 1", set(TYPED), TYPED) == {
        "check": "parser", "rejected": False, "warnings": [], "problems": set(), "logic_check": [], "reads": []}


def test_the_engine_covers_for_a_missing_parser(monkeypatch):
    parser(monkeypatch, None)
    engine(monkeypatch, BAD_REGEX)
    verdict = g.inspect("DeviceProcessEvents | where Whatever == 1", set(TYPED), TYPED)
    assert verdict["check"] == "engine" and verdict["warnings"] == [BAD_REGEX["error"]]
    engine(monkeypatch, None)
    assert g.inspect("DeviceProcessEvents | where Whatever == 1", set(TYPED), TYPED)["check"] == "text"


def test_advice_on_a_query_that_ran_is_a_warning_but_not_a_rejection(monkeypatch):
    parser(monkeypatch, CLEAN)
    engine(monkeypatch, RAN)
    verdict = g.inspect("DeviceProcessEvents | where Timestamp > ago(90d)", set(TYPED), TYPED)
    assert verdict["check"] == "engine" and verdict["rejected"] is False
    assert len(verdict["warnings"]) == 1 and "30 days" in verdict["warnings"][0]
    engine(monkeypatch, None)                # the same holds when only the parser looked
    verdict = g.inspect("DeviceProcessEvents | where Timestamp > ago(90d)", set(TYPED), TYPED)
    assert verdict["check"] == "parser" and verdict["rejected"] is False and len(verdict["warnings"]) == 1


def test_check_query_records_the_stage_and_whether_the_query_was_rejected(monkeypatch):
    parser(monkeypatch, CLEAN)
    engine(monkeypatch, BAD_REGEX)
    sq = g.check_query({"kql": "DeviceProcessEvents | take 1"}, "", [], set(TYPED), TYPED)
    assert (sq["check"], sq["rejected"], sq["warnings"]) == ("engine", True, [BAD_REGEX["error"]])
    engine(monkeypatch, RAN)
    sq = g.check_query({"kql": "DeviceProcessEvents | take 1"}, "", [], set(TYPED), TYPED)
    assert (sq["check"], sq["rejected"], sq["warnings"]) == ("engine", False, [])


def test_an_empty_query_never_reaches_the_engine(monkeypatch):
    asked = engine(monkeypatch, RAN)
    assert g.inspect("", set(TYPED), TYPED)["check"] == "text" and asked == []


# --- 3.0 stage 3: an ActionType value the portal does not document is a warning (huntagent/literals.py)

DOCS = {"UrlClickEvents": ["ClickAllowed", "ClickBlocked"]}
USES = {"errors": [], "columns": ["Timestamp"], "tables": ["UrlClickEvents"],
        "literals": [{"column": "ActionType", "table": "UrlClickEvents", "op": "in",
                      "values": ["ClickAllowed", "UrlClickEvent"], "line": 6}]}
NOT_DOCUMENTED = ('ActionType "UrlClickEvent" is not a documented value for UrlClickEvents '
                  "(documented: ClickAllowed, ClickBlocked)")


def test_an_undocumented_action_type_is_a_warning_with_its_line_and_not_a_rejection(monkeypatch):
    parser(monkeypatch, USES)
    monkeypatch.setattr(g.literals, "documented", lambda: DOCS)
    assert g.inspect("UrlClickEvents | take 1", set(TYPED), TYPED) == {
        "check": "parser", "rejected": False, "warnings": ["line 6: " + NOT_DOCUMENTED], "problems": {NOT_DOCUMENTED},
        "logic_check": [], "reads": ["UrlClickEvents"]}


def test_an_undocumented_action_type_is_still_reported_when_the_query_ran(monkeypatch):
    parser(monkeypatch, USES)
    engine(monkeypatch, RAN)
    monkeypatch.setattr(g.literals, "documented", lambda: DOCS)
    verdict = g.inspect("UrlClickEvents | take 1", set(TYPED), TYPED)
    assert (verdict["check"], verdict["rejected"], verdict["warnings"]) == ("engine", False, ["line 6: " + NOT_DOCUMENTED])


def test_without_a_reference_list_no_value_is_questioned(monkeypatch):
    parser(monkeypatch, USES)
    monkeypatch.setattr(g.literals, "documented", lambda: {})
    assert g.inspect("UrlClickEvents | take 1", set(TYPED), TYPED)["warnings"] == []


@pytest.mark.real_parser
@pytest.mark.skipif(not g.kqlparse.installed(), reason="kql parser not installed")
def test_end_to_end_the_real_parser_catches_a_column_from_the_wrong_table():
    kql = "EntraIdSignInEvents\n| where Timestamp > ago(1d)\n| project Timestamp, AccountUpn, FileName"
    verdict = g.inspect(kql, set(TYPED), TYPED)
    assert verdict["check"] == "parser"
    assert verdict["warnings"] == ["line 3: The name 'FileName' does not refer to any known column, table, "
                                   "variable or function."]
    assert g.inspect("EntraIdSignInEvents | project Timestamp, AccountUpn", set(TYPED), TYPED)["warnings"] == []


@pytest.mark.real_parser
@pytest.mark.real_engine
@pytest.mark.skipif(not (g.kqlparse.installed() and g.kusto.available()), reason="needs the parser and the emulator")
def test_end_to_end_the_engine_refuses_a_query_the_parser_accepts():
    lookahead = 'DeviceProcessEvents\n| where FileName matches regex "^(?!svchost)\\\\w+\\\\.exe$"\n| project Timestamp'
    with g.kusto.session(TYPED, "test"):
        verdict = g.inspect(lookahead, set(TYPED), TYPED)
        assert verdict["check"] == "engine" and verdict["rejected"] is True
        assert "Regex pattern is ill-formed" in verdict["warnings"][0]
        assert g.inspect("DeviceProcessEvents | project Timestamp, FileName", set(TYPED), TYPED) == {
            "check": "engine", "rejected": False, "warnings": [], "problems": set(), "logic_check": [],
            "reads": ["DeviceProcessEvents"]}
    assert g.inspect("DeviceProcessEvents | project Timestamp, FileName", set(TYPED), TYPED)["check"] == "parser"



# --- the logic check (huntagent/logic.py): what the bound tree shows is wrong with a valid query's logic

BINNED = {"errors": [], "columns": ["Timestamp"], "tables": ["DeviceProcessEvents"],
          "logic": {"comparisons": [], "approx": [],
                    "binned": [{"span": "1h", "names": ["SignalCount"], "limits": [2], "line": 9}]}}


def test_a_logic_finding_is_reported_apart_from_the_parser_s_warnings_and_is_not_a_rejection(monkeypatch):
    parser(monkeypatch, BINNED)
    verdict = g.inspect("DeviceProcessEvents | take 1", set(TYPED), TYPED)
    assert (verdict["check"], verdict["rejected"], verdict["warnings"]) == ("parser", False, [])
    assert len(verdict["logic_check"]) == 1 and verdict["logic_check"][0].startswith("line 9: SignalCount is counted in fixed 1h bins")
    assert verdict["problems"] == {verdict["logic_check"][0].removeprefix("line 9: ")}     # compared without the line
    assert verdict["reads"] == ["DeviceProcessEvents"]


def test_logic_is_not_judged_on_a_query_the_parser_rejected(monkeypatch):
    parser(monkeypatch, dict(BINNED, errors=PARSED_BAD["errors"]))
    verdict = g.inspect("DeviceProcessEvents | take 1", set(TYPED), TYPED)
    assert verdict["rejected"] is True and verdict["logic_check"] == []


def test_a_logic_finding_is_still_reported_when_the_query_ran(monkeypatch):
    parser(monkeypatch, BINNED)
    engine(monkeypatch, RAN)
    verdict = g.inspect("DeviceProcessEvents | take 1", set(TYPED), TYPED)
    assert (verdict["check"], verdict["rejected"], len(verdict["logic_check"])) == ("engine", False, 1)


def test_check_query_keeps_the_logic_findings_and_the_tables_read_with_the_query(monkeypatch):
    parser(monkeypatch, BINNED)
    sq = g.check_query({"kql": "DeviceProcessEvents | take 1"}, "", [], set(TYPED), TYPED)
    assert len(sq["logic_check"]) == 1 and sq["reads"] == ["DeviceProcessEvents"] and sq["warnings"] == []


def test_without_the_parser_the_tables_read_come_from_the_query_s_text():
    verdict = g.inspect("DeviceProcessEvents // EntraIdSignInEvents later\n| take 1", set(TYPED), TYPED)
    assert (verdict["check"], verdict["logic_check"], verdict["reads"]) == ("text", [], ["DeviceProcessEvents"])


# --- the card against the query: `look_for` is what the query checks, `follow_up` is the rest

CARD_TABLES = {"DeviceEvents", "DeviceRegistryEvents", "DeviceProcessEvents"}
READS_EVENTS = {"errors": [], "columns": ["Timestamp"], "tables": ["DeviceEvents"],
                "literals": [{"column": "ActionType", "table": "DeviceEvents", "op": "==",
                              "values": ["CreateRemoteThreadApiCall"], "line": 2}]}
CARD_ACTS = {"DeviceEvents": ["CreateRemoteThreadApiCall", "ScheduledTaskCreated"]}


def card(**kw):
    h = {"hypothesis": "If X is active, we would see remote threads in DeviceEvents.",
         "look_for": ["DeviceEvents: ActionType = CreateRemoteThreadApiCall into a browser.",
                      "DeviceEvents: ActionType = ScheduledTaskCreated on the same DeviceId within an hour.",
                      "DeviceRegistryEvents: RegistryKey containing 'WmdmPmSp' under Services."],
         "follow_up": ["Review the account's sign-ins."],
         "starter_query": {"kql": "DeviceEvents | where ActionType == 'CreateRemoteThreadApiCall'"}}
    h.update(kw)
    return h


def test_steps_the_query_does_not_do_are_moved_from_look_for_to_follow_up(monkeypatch):
    parser(monkeypatch, READS_EVENTS)
    monkeypatch.setattr(g.literals, "documented", lambda: CARD_ACTS)
    h = card()
    notes = g.settle_card(h, CARD_TABLES, TYPED)
    assert h["look_for"] == ["DeviceEvents: ActionType = CreateRemoteThreadApiCall into a browser."]
    assert h["follow_up"] == ["DeviceEvents: ActionType = ScheduledTaskCreated on the same DeviceId within an hour.",
                              "DeviceRegistryEvents: RegistryKey containing 'WmdmPmSp' under Services.",
                              "Review the account's sign-ins."]
    assert len(notes) == 2 and "ScheduledTaskCreated" in notes[0] and "DeviceRegistryEvents" in notes[1]
    assert h["card_notes"] == []


def test_a_card_that_agrees_with_its_query_is_left_as_it_is(monkeypatch):
    parser(monkeypatch, READS_EVENTS)
    monkeypatch.setattr(g.literals, "documented", lambda: CARD_ACTS)
    h = card(look_for=["DeviceEvents: ActionType = CreateRemoteThreadApiCall into a browser."])
    assert g.settle_card(h, CARD_TABLES, TYPED) == []
    assert h["follow_up"] == ["Review the account's sign-ins."] and h["card_notes"] == []


def test_a_hypothesis_that_names_a_table_the_query_never_reads_is_noted_on_the_card(monkeypatch):
    parser(monkeypatch, READS_EVENTS)
    monkeypatch.setattr(g.literals, "documented", lambda: CARD_ACTS)
    h = card(hypothesis="We would see threads in DeviceEvents and a service key in DeviceRegistryEvents.", look_for=[])
    g.settle_card(h, CARD_TABLES, TYPED)
    assert len(h["card_notes"]) == 1 and "DeviceRegistryEvents" in h["card_notes"][0]


def test_a_hunt_without_a_query_keeps_its_card(monkeypatch):
    parser(monkeypatch, None)
    h = card(starter_query={"kql": ""})
    assert g.settle_card(h, CARD_TABLES, TYPED) == [] and len(h["look_for"]) == 3


def test_the_new_card_fields_are_scrubbed_like_the_rest():
    h, issues = g.check_hypothesis(hyp(follow_up=["Then check 198.51.100.99 in DeviceNetworkEvents."],
                                       blind_spots=["Nothing records a read of " + "d" * 64 + "."]), HAY, REG, TABLES)
    assert g.REDACTED in h["follow_up"][0] and g.REDACTED in h["blind_spots"][0] and len(issues) >= 2


# --- deprecated tables (2026-12-28): Microsoft replaced both Beta sign-in tables on 2026-10-19

BETA = "AADSignInEventsBeta\n| where Timestamp > ago(1d)\n| project Timestamp, AccountUpn"


def test_a_query_on_a_deprecated_table_is_told_what_replaced_it():
    v = g.inspect(BETA, {"EntraIdSignInEvents"}, {"EntraIdSignInEvents": ["Timestamp", "AccountUpn"]})
    hint = [w for w in v["warnings"] if "deprecated" in w]
    assert len(hint) == 1 and "AADSignInEventsBeta" in hint[0] and "use EntraIdSignInEvents" in hint[0]
    assert any("deprecated" in p for p in v["problems"])


def test_the_parser_s_rejection_of_a_deprecated_table_comes_with_the_same_hint(monkeypatch):
    monkeypatch.setattr(g.kqlparse, "check", lambda kql, columns: {
        "errors": [{"code": "KS142", "line": 1, "message": "The name 'AADSpnSignInEventsBeta' does not refer to any known table."}],
        "columns": None, "tables": []})
    v = g.inspect(BETA.replace("AADSignIn", "AADSpnSignIn"), {"EntraIdSpnSignInEvents"}, {})
    assert v["rejected"] is True and v["warnings"][0].startswith("line 1:")
    assert any("AADSpnSignInEventsBeta is deprecated" in w and "use EntraIdSpnSignInEvents" in w for w in v["warnings"])


def test_a_query_on_the_replacement_table_gets_no_hint():
    v = g.inspect(BETA.replace("AADSignInEventsBeta", "EntraIdSignInEvents"), {"EntraIdSignInEvents"},
                  {"EntraIdSignInEvents": ["Timestamp", "AccountUpn"]})
    assert not any("deprecated" in w for w in v["warnings"])


def test_the_shipped_schema_no_longer_offers_the_deprecated_tables():
    from huntagent import config
    focus, all_tables = config.load_tables()
    columns = config.load_columns()
    for old, new in g.DEPRECATED_TABLES.items():
        assert old not in all_tables and old not in columns, old
        assert new in all_tables and new in columns, new
