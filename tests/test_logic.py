from huntagent import logic

SHA = "fa41e9479a82742cbcb8a43c94f86384c74eec54edaf417ee5e1eaf629b4f506"
SHA_B = "e87c93b927b639e3df361ea6e01edf1d999f2d2ce46bb2526f4ffe5a1d666ca6"
ACTS = {"DeviceEvents": ["CreateRemoteThreadApiCall", "ScheduledTaskCreated", "DnsQueryResponse"],
        "DeviceNetworkEvents": ["ConnectionSuccess", "DnsConnectionInspected", "SslConnectionInspected"],
        "DeviceRegistryEvents": ["RegistryValueSet"]}
TABLES = {"DeviceEvents", "DeviceProcessEvents", "DeviceFileEvents", "DeviceImageLoadEvents", "DeviceNetworkEvents",
          "DeviceRegistryEvents", "EmailAttachmentInfo", "EntraIdSignInEvents"}


def cmp(column, op, *values, table="DeviceProcessEvents", negated=False, anchored=False, line=3):
    return {"column": column, "table": table, "op": op, "values": list(values), "count": len(values),
            "negated": negated, "anchored": anchored, "line": line}


def parsed(*comparisons, tables=("DeviceProcessEvents",), approx=(), binned=(), literals=()):
    return {"errors": [], "tables": list(tables), "literals": list(literals),
            "logic": {"comparisons": list(comparisons), "approx": list(approx), "binned": list(binned)}}


def kinds(found):
    return [f["kind"] for f in found]


# --- nothing to say

def test_a_query_with_nothing_wrong_raises_nothing():
    assert logic.query_findings(parsed(cmp("FileName", "in~", "powershell.exe"))) == []


def test_a_parser_answer_from_before_the_logic_facts_existed_raises_nothing():
    assert logic.query_findings({"errors": [], "tables": ["DeviceProcessEvents"]}) == []
    assert logic.query_findings(None) == []


# --- an exclusion by file name alone

def test_an_exclusion_by_file_name_alone_is_flagged_with_its_column_and_a_few_names():
    found = logic.query_findings(parsed(cmp("InitiatingProcessFileName", "!in~", "chrome.exe", "msedge.exe", "brave.exe",
                                            "discord.exe", "msmpeng.exe", negated=True)))
    assert kinds(found) == ["name-only-exclusion"]
    text = found[0]["text"]
    assert "InitiatingProcessFileName" in text and "chrome.exe" in text and "folder" in text
    assert "msmpeng.exe" not in text and "2 more" in text          # the list is cut for the reader


def test_an_exclusion_tied_to_a_folder_or_signer_is_fine():
    assert logic.query_findings(parsed(cmp("InitiatingProcessFileName", "in~", "chrome.exe", negated=True, anchored=True))) == []


def test_matching_a_file_name_is_not_an_exclusion():
    assert logic.query_findings(parsed(cmp("FileName", "in~", "powershell.exe", "pwsh.exe"))) == []


def test_only_file_name_columns_count_as_names():
    assert logic.query_findings(parsed(cmp("AccountName", "!in~", "system", negated=True),
                                       cmp("InitiatingProcessVersionInfoOriginalFileName", "!in~", "x.exe", negated=True))) == []


def test_the_same_exclusion_used_in_two_stages_is_one_finding():
    use = cmp("InitiatingProcessFileName", "!in~", "chrome.exe", negated=True)
    assert len(logic.query_findings(parsed(use, dict(use, line=9)))) == 1


# --- a threshold on a count taken in fixed time bins

def test_a_threshold_on_a_count_in_fixed_bins_is_flagged():
    found = logic.query_findings(parsed(binned=[{"span": "1h", "names": ["SignalCount", "StrongHits"], "limits": [2, 0],
                                                 "line": 34}]))
    assert kinds(found) == ["fixed-bins"]
    assert "1h" in found[0]["text"] and "SignalCount" in found[0]["text"] and "StrongHits" not in found[0]["text"]


def test_a_test_for_any_event_in_a_bin_is_not_a_threshold():
    assert logic.query_findings(parsed(binned=[{"span": "1h", "names": ["Hits"], "limits": [0], "line": 4}])) == []


# --- a threshold on a distinct count

def test_a_threshold_on_a_dcount_is_not_a_finding():
    # dcount() is exact for small sets (about 1,000 values at default accuracy, per Microsoft Learn),
    # and the thresholds hunts use are far below that
    assert logic.query_findings(parsed(approx=[{"name": "SignalCount", "fn": "dcount", "line": 35}])) == []


# --- `has` matches whole terms

def test_has_on_a_stem_defender_never_writes_as_a_whole_term_is_flagged():
    found = logic.query_findings(parsed(cmp("RegistryKey", "has", "ControlSet")))
    assert kinds(found) == ["whole-term"] and "ControlSet001" in found[0]["text"] and "contains" in found[0]["text"]
    found = logic.query_findings(parsed(cmp("ProcessCommandLine", "has_any", "http", "iex")))
    assert kinds(found) == ["whole-term"] and "https" in found[0]["text"]
    found = logic.query_findings(parsed(cmp("ProcessCommandLine", "has_any", "-enc", "bypass")))
    assert kinds(found) == ["whole-term"] and "-EncodedCommand" in found[0]["text"]


def test_has_on_a_whole_term_and_contains_on_a_stem_are_fine():
    assert logic.query_findings(parsed(cmp("RegistryKey", "has", "Services"), cmp("RegistryKey", "contains", "ControlSet"),
                                       cmp("ProcessCommandLine", "has_any", "https", "http://"))) == []


# --- a file stage that only sees one way of writing a file

def test_a_file_stage_that_keeps_only_created_files_is_flagged():
    lit = {"column": "ActionType", "table": "DeviceFileEvents", "op": "==", "values": ["FileCreated"], "line": 6}
    found = logic.query_findings(parsed(tables=("DeviceFileEvents",), literals=[lit]))
    assert kinds(found) == ["file-action"] and "FileRenamed" in found[0]["text"] and found[0]["line"] == 6


def test_a_file_stage_that_also_keeps_renames_or_reads_another_table_is_fine():
    both = {"column": "ActionType", "table": "DeviceFileEvents", "op": "in", "values": ["FileCreated", "FileRenamed"], "line": 6}
    other = {"column": "ActionType", "table": "DeviceEvents", "op": "==", "values": ["FileCreated"], "line": 6}
    assert logic.query_findings(parsed(tables=("DeviceFileEvents", "DeviceEvents"), literals=[both, other])) == []


# --- a list that holds nothing but a removed indicator

def test_a_list_holding_only_a_removed_indicator_is_flagged_for_what_it_now_does():
    found = logic.query_findings(parsed(cmp("IPAddress", "!in", "UNVERIFIED_IOC_REMOVED")))
    assert kinds(found) == ["placeholder"] and "every row" in found[0]["text"]
    found = logic.query_findings(parsed(cmp("RemoteUrl", "has_any", "UNVERIFIED_IOC_REMOVED")))
    assert kinds(found) == ["placeholder"] and "never" in found[0]["text"]
    mixed = logic.query_findings(parsed(cmp("RemoteIP", "in", "UNVERIFIED_IOC_REMOVED", "203.0.113.77")))
    assert "placeholder" not in kinds(mixed)


# --- a domain suffix with no dot in front

def test_a_domain_suffix_without_a_leading_dot_is_flagged():
    found = logic.query_findings(parsed(cmp("SenderFromDomain", "endswith", "lastpass.com"), tables=("EmailEvents",)))
    assert kinds(found) == ["loose-suffix"] and "evil-lastpass.com" in found[0]["text"]


def test_a_dotted_suffix_and_a_file_extension_are_fine():
    assert logic.query_findings(parsed(cmp("UrlDomain", "endswith", ".lastpass.com"), cmp("FileName", "endswith", ".exe"),
                                       cmp("FolderPath", "endswith", "cmd.exe"), tables=("EmailUrlInfo",))) == []


# --- where a list of hashes is looked for

def test_hashes_compared_only_with_the_created_process_are_flagged_with_what_is_missing():
    found = logic.query_findings(parsed(cmp("SHA256", "in", SHA, SHA_B)))
    assert kinds(found) == ["hash-pivot"]
    text = found[0]["text"]
    assert "DeviceProcessEvents.SHA256" in text
    assert "InitiatingProcessSHA256" in text and "DeviceFileEvents" in text and "DeviceImageLoadEvents" in text


def test_hashes_looked_for_in_every_place_a_file_shows_up_are_fine():
    every = [cmp(c, "in", SHA, table=t) for t in ("DeviceProcessEvents", "DeviceFileEvents", "DeviceImageLoadEvents")
             for c in ("SHA256", "InitiatingProcessSHA256")]
    assert logic.query_findings(parsed(*every, tables=("DeviceProcessEvents", "DeviceFileEvents",
                                                       "DeviceImageLoadEvents"))) == []


def test_only_the_missing_places_are_named():
    found = logic.query_findings(parsed(cmp("SHA256", "in", SHA), cmp("InitiatingProcessSHA256", "in", SHA),
                                        cmp("SHA256", "in", SHA, table="DeviceFileEvents"),
                                        tables=("DeviceProcessEvents", "DeviceFileEvents")))
    assert kinds(found) == ["hash-pivot"]
    assert "DeviceImageLoadEvents" in found[0]["text"] and "DeviceFileEvents." not in found[0]["text"].split("also")[1]


def test_an_attachment_hash_in_an_email_hunt_is_not_asked_to_search_devices():
    assert logic.query_findings(parsed(cmp("SHA256", "in", SHA, table="EmailAttachmentInfo"),
                                       tables=("EmailAttachmentInfo",))) == []


def test_a_hash_column_compared_with_hashes_of_another_length_never_matches():
    found = logic.query_findings(parsed(cmp("SHA256", "in", "e4537a1762fcafd2fd96bfc825bad34f9db9a24d",
                                            table="EmailAttachmentInfo")))
    assert kinds(found) == ["never-matches"] and "SHA256" in found[0]["text"]


def test_a_mixed_list_compared_with_each_hash_column_is_fine():
    mixed = (SHA, "e4537a1762fcafd2fd96bfc825bad34f9db9a24d", "d726a8b4886c636f76ca6d30ef6a6ff4")
    found = logic.query_findings(parsed(cmp("SHA256", "in", *mixed, table="EmailAttachmentInfo"),
                                        cmp("SHA1", "in", *mixed, table="EmailAttachmentInfo")))
    assert "never-matches" not in kinds(found)


def test_upper_case_hashes_compared_case_sensitively_never_match():
    found = logic.query_findings(parsed(cmp("SHA256", "in", SHA.upper(), table="EmailAttachmentInfo")))
    assert kinds(found) == ["never-matches"] and "lower case" in found[0]["text"]
    assert logic.query_findings(parsed(cmp("SHA256", "in~", SHA.upper(), table="EmailAttachmentInfo"))) == []


# --- an address column compared with something that is not an address

def test_an_ip_column_compared_only_with_host_names_is_flagged():
    found = logic.query_findings(parsed(cmp("RemoteIP", "in", "cctv-update.top", "108-security.hiv",
                                            table="DeviceNetworkEvents")))
    assert kinds(found) == ["never-matches"]
    assert "cctv-update.top" in found[0]["text"] and "RemoteIP" in found[0]["text"]


def test_one_mixed_indicator_list_compared_with_both_columns_is_fine():
    # `RemoteUrl has_any (iocs) or RemoteIP in (iocs)`: the addresses match here, the names there
    found = logic.query_findings(parsed(cmp("RemoteIP", "in", "cctv-update.top", "156.246.94.183",
                                            table="DeviceNetworkEvents")))
    assert "never-matches" not in kinds(found)


def test_addresses_ranges_and_the_gate_s_placeholder_are_addresses():
    assert logic.query_findings(parsed(cmp("RemoteIP", "in", "156.246.94.183", "2a02:4780:75:359a::1", "10.0.0.0/8",
                                           "UNVERIFIED_IOC_REMOVED", table="DeviceNetworkEvents"),
                                       cmp("RemoteIPType", "==", "Public", table="DeviceNetworkEvents"))) == []


# --- host names looked for only where the sensor often has none

def test_host_names_matched_only_on_remoteurl_are_flagged():
    found = logic.query_findings(parsed(cmp("RemoteUrl", "has_any", "directormanage.site", "coolinfo.online",
                                            table="DeviceNetworkEvents"), tables=("DeviceNetworkEvents",)))
    assert kinds(found) == ["host-pivot"] and "DnsQueryResponse" in found[0]["text"]


def test_a_dns_backstop_settles_it():
    dns = {"column": "ActionType", "table": "DeviceEvents", "op": "==", "values": ["DnsQueryResponse"], "line": 9}
    assert logic.query_findings(parsed(cmp("RemoteUrl", "has_any", "coolinfo.online", table="DeviceNetworkEvents"),
                                       tables=("DeviceNetworkEvents", "DeviceEvents"), literals=[dns])) == []


def test_a_word_that_is_not_a_host_name_is_not_a_host_pivot():
    assert logic.query_findings(parsed(cmp("RemoteUrl", "has_any", "zoom", "teams", table="DeviceNetworkEvents"))) == []


# --- the card against the query

def hunt(look_for, hypothesis="If X, we would see Y in DeviceEvents."):
    return {"hypothesis": hypothesis, "look_for": look_for}


def test_a_step_that_names_a_table_the_query_never_reads_is_flagged_by_number():
    found = logic.card_findings(hunt(["DeviceEvents: remote thread into a browser.",
                                      "DeviceRegistryEvents: RegistryKey containing 'WmdmPmSp' under Services."]),
                                parsed(tables=("DeviceEvents",)), TABLES, ACTS)
    assert kinds(found) == ["card-step"]
    assert "step 2" in found[0]["text"] and "DeviceRegistryEvents" in found[0]["text"]


def test_a_step_that_names_an_event_type_the_query_never_compares_is_flagged():
    used = {"column": "ActionType", "table": "DeviceEvents", "op": "in", "values": ["CreateRemoteThreadApiCall"], "line": 5}
    found = logic.card_findings(hunt(["DeviceEvents: ActionType = CreateRemoteThreadApiCall into chrome.exe.",
                                      "DeviceEvents: ActionType = ScheduledTaskCreated on the same DeviceId within an hour."]),
                                parsed(tables=("DeviceEvents",), literals=[used]), TABLES, ACTS)
    assert kinds(found) == ["card-step"]
    assert "step 2" in found[0]["text"] and "ScheduledTaskCreated" in found[0]["text"]


def test_steps_the_query_does_cover_raise_nothing():
    used = {"column": "ActionType", "table": "DeviceEvents", "op": "in",
            "values": ["CreateRemoteThreadApiCall", "ScheduledTaskCreated"], "line": 5}
    assert logic.card_findings(hunt(["DeviceEvents: ActionType = CreateRemoteThreadApiCall or ScheduledTaskCreated.",
                                     "Review the account's other activity that day."]),
                               parsed(tables=("DeviceEvents",), literals=[used]), TABLES, ACTS) == []


def test_a_hypothesis_that_names_a_table_the_query_never_reads_is_flagged():
    found = logic.card_findings(hunt(["DeviceEvents: x"], hypothesis="We would see A in DeviceEvents and B in EntraIdSignInEvents."),
                                parsed(tables=("DeviceEvents",)), TABLES, ACTS)
    assert kinds(found) == ["card-hypothesis"] and "EntraIdSignInEvents" in found[0]["text"]


def test_without_the_parser_the_card_is_compared_with_the_query_s_text():
    kql = "DeviceEvents\n| where ActionType == 'CreateRemoteThreadApiCall' // DeviceRegistryEvents later\n| take 1"
    found = logic.card_findings(hunt(["DeviceEvents: threads.", "DeviceRegistryEvents: the service key."]),
                                None, TABLES, ACTS, kql=kql)
    assert kinds(found) == ["card-step"] and "DeviceRegistryEvents" in found[0]["text"]


def test_a_card_without_steps_or_a_query_is_left_alone():
    assert logic.card_findings({"hypothesis": "x"}, parsed(), TABLES, ACTS) == []
    assert logic.card_findings(hunt(["DeviceRegistryEvents: x"]), None, TABLES, ACTS, kql="") == []


# --- how findings are worded for comparison

def test_a_finding_s_text_carries_no_line_number_so_a_moved_line_is_the_same_problem():
    a = logic.query_findings(parsed(cmp("InitiatingProcessFileName", "!in~", "chrome.exe", negated=True, line=4)))
    b = logic.query_findings(parsed(cmp("InitiatingProcessFileName", "!in~", "chrome.exe", negated=True, line=40)))
    assert a[0]["text"] == b[0]["text"] and a[0]["line"] != b[0]["line"]
