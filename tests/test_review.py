from huntagent import grounding as g
from huntagent import llm, review

TABLES = {"DeviceEvents", "DeviceProcessEvents", "DeviceRegistryEvents"}
COLS = {"DeviceEvents": {"Timestamp": "datetime", "DeviceId": "string", "ActionType": "string", "FileName": "string",
                         "InitiatingProcessFileName": "string", "InitiatingProcessFolderPath": "string"},
        "DeviceProcessEvents": {"Timestamp": "datetime", "DeviceId": "string", "FileName": "string"},
        "DeviceRegistryEvents": {"Timestamp": "datetime", "DeviceId": "string", "RegistryKey": "string"}}
HAY = g.normalize("[O3] sample indicators: domain=evil-cdn[.]net; IPv4=203.0.113.77")
OLD = ('DeviceEvents\n| where Timestamp > ago(7d)\n| where ActionType == "CreateRemoteThreadApiCall"\n'
       '| where InitiatingProcessFileName !in~ ("chrome.exe")\n| project Timestamp, DeviceId')
NEW = OLD.replace('| where InitiatingProcessFileName !in~ ("chrome.exe")',
                  '| where not(InitiatingProcessFileName in~ ("chrome.exe") and '
                  'InitiatingProcessFolderPath startswith @"c:\\program files\\")')


def hunt(rank=1, kql=OLD):
    sq = {"kql": kql, "why_this_query": "w", "logic": ["1. reads remote threads"], "tuning": ["t"]}
    return {"rank": rank, "title": f"hunt {rank}", "lane": "Endpoint (MDE)", "hypothesis": "If X, we would see Y in DeviceEvents.",
            "why_today": "O3 says so", "attack": [{"id": "T1055.001", "name": "DLL Injection"}],
            "tables": ["DeviceEvents", "DeviceRegistryEvents"],
            "look_for": ["DeviceEvents: remote threads into a browser.", "DeviceRegistryEvents: the service key."],
            "follow_up": [], "blind_spots": [], "false_positives": ["EDR agents"],
            "iocs": [{"type": "domain", "value": "evil-cdn.net", "context": "O3 C2"}], "_grounding": [],
            "starter_query": g.check_query(sq, HAY, [], TABLES, COLS)}


def finding(problem="The allowlist is by file name alone.", severity="high", fixed=True, note="Tied to the install folder."):
    return {"severity": severity, "problem": problem, "fixed": fixed, "note": note}


def revision(rank=1, kql=NEW, revised=True, findings=None, **card):
    out = {"rank": rank, "revised": revised, "findings": [finding()] if findings is None else findings,
           "hypothesis": "If X, we would see Y in DeviceEvents, from a program outside its install folder.",
           "look_for": ["DeviceEvents: remote threads into a browser."],
           "follow_up": ["DeviceRegistryEvents: the service key."], "blind_spots": ["Direct system calls leave no event."],
           "false_positives": ["EDR agents", "Password managers"],
           "starter_query": {"kql": kql, "why_this_query": "w2", "logic": ["1. reads remote threads, minus trusted installs"],
                             "tuning": ["t2"]}}
    out.update(card)
    return out


# --- what the reviewer is shown

def test_the_prompt_shows_each_hunt_s_card_query_and_what_code_already_found(monkeypatch):
    monkeypatch.setattr(g, "card_findings", lambda h, tables, columns=None: [
        {"kind": "card-step", "step": 2, "line": None, "text": "step 2 of 'look for' names DeviceRegistryEvents"}])
    h = hunt()
    h["starter_query"]["logic_check"] = ["line 4: excludes by file name alone (InitiatingProcessFileName !in~ chrome.exe)"]
    p = review.build_prompt([h], TABLES, COLS, {"DeviceEvents": ["CreateRemoteThreadApiCall"]})
    for needle in ('<hunt rank="1">', "If X, we would see Y in DeviceEvents.", "1. DeviceEvents: remote threads into a browser.",
                   "2. DeviceRegistryEvents: the service key.", OLD, "1. reads remote threads", "EDR agents",
                   "domain: evil-cdn.net (O3 C2)", "line 4: excludes by file name alone",
                   "step 2 of 'look for' names DeviceRegistryEvents",
                   "DeviceRegistryEvents: Timestamp (datetime), DeviceId, RegistryKey", "DeviceEvents: CreateRemoteThreadApiCall"):
        assert needle in p, needle


def test_a_hunt_code_found_nothing_in_says_so_and_a_hunt_without_a_query_is_not_sent():
    agrees = dict(hunt(), look_for=["DeviceEvents: remote threads into a browser."])
    p = review.build_prompt([agrees, dict(hunt(2), starter_query={"kql": ""})], TABLES, COLS)
    assert "(nothing)" in p and '<hunt rank="2">' not in p
    assert "step 2 of 'look for' names DeviceRegistryEvents" in review.build_prompt([hunt()], TABLES, COLS)


# --- what becomes of a review

def test_an_accepted_revision_replaces_the_query_and_every_part_of_the_card_that_must_agree_with_it():
    hyps = [hunt()]
    notes = review.apply(hyps, [revision()], HAY, TABLES, COLS)
    h = hyps[0]
    assert h["starter_query"]["kql"] == NEW and h["starter_query"]["why_this_query"] == "w2"
    assert h["starter_query"]["check"] == "text"                       # it went through the query check again
    assert h["hypothesis"].endswith("outside its install folder.")
    assert h["look_for"] == ["DeviceEvents: remote threads into a browser."]
    assert h["follow_up"] == ["DeviceRegistryEvents: the service key."]
    assert h["blind_spots"] == ["Direct system calls leave no event."] and len(h["false_positives"]) == 2
    assert h["review"] == {"revised": True, "findings": [finding()]}
    assert h["title"] == "hunt 1" and h["iocs"] and h["why_today"] == "O3 says so"      # the rest is not the reviewer's
    assert notes == ["#1: revised (1 fixed, 0 left open)"]


def test_a_review_that_changes_nothing_keeps_the_hunt_and_its_findings_as_open():
    hyps = [hunt()]
    notes = review.apply(hyps, [revision(revised=False, findings=[finding(fixed=True)])], HAY, TABLES, COLS)
    assert hyps[0]["starter_query"]["kql"] == OLD and len(hyps[0]["look_for"]) == 2
    assert hyps[0]["review"] == {"revised": False, "findings": [finding(fixed=False)]}
    assert notes == ["#1: not revised, 1 finding(s) left open"]


def test_a_clean_bill_is_recorded_too():
    hyps = [hunt()]
    review.apply(hyps, [revision(revised=False, findings=[])], HAY, TABLES, COLS)
    assert hyps[0]["review"] == {"revised": False, "findings": []}


def test_a_revision_that_adds_an_indicator_the_intel_does_not_hold_is_refused():
    hyps = [hunt()]
    notes = review.apply(hyps, [revision(kql=NEW + '\n| where FileName == "198.51.100.9"')], HAY, TABLES, COLS)
    assert hyps[0]["starter_query"]["kql"] == OLD
    assert hyps[0]["review"]["revised"] is False and "indicator" in hyps[0]["review"]["refused"]
    assert hyps[0]["review"]["findings"] == [finding(fixed=False)] and "refused" in notes[0]
    hyps = [hunt()]
    review.apply(hyps, [revision(follow_up=["Then look for 198.51.100.9."])], HAY, TABLES, COLS)
    assert hyps[0]["starter_query"]["kql"] == OLD and "refused" in hyps[0]["review"]


def test_an_indicator_from_the_intel_may_be_used_by_the_reviewer():
    hyps = [hunt()]
    review.apply(hyps, [revision(follow_up=["Then look for 203.0.113.77 in DeviceNetworkEvents."])], HAY, TABLES, COLS)
    assert hyps[0]["review"]["revised"] is True and "203.0.113.77" in hyps[0]["follow_up"][0]


def test_findings_are_scrubbed_and_tidied_like_any_model_text():
    hyps = [hunt()]
    raw = [finding(problem="It misses 198.51.100.9.", note=""), {"severity": "urgent", "problem": "  ", "fixed": True, "note": "x"},
           {"severity": "urgent", "problem": "Odd severity.", "fixed": True, "note": "n"}, "not a finding"]
    review.apply(hyps, [revision(findings=raw)], HAY, TABLES, COLS)
    found = hyps[0]["review"]["findings"]
    assert [f["severity"] for f in found] == ["high", "medium"]
    assert g.REDACTED in found[0]["problem"] and "198.51.100.9" not in found[0]["problem"]


def test_an_empty_look_for_in_a_revision_keeps_the_old_steps():
    hyps = [hunt()]
    review.apply(hyps, [revision(look_for=[])], HAY, TABLES, COLS)
    assert hyps[0]["review"]["revised"] is True and len(hyps[0]["look_for"]) == 2


def test_a_review_for_a_hunt_that_was_not_sent_or_a_malformed_one_changes_nothing():
    hyps = [hunt()]
    assert review.apply(hyps, [revision(rank=7), "junk", {"rank": 1, "revised": True}], HAY, TABLES, COLS) == [
        "#1: not revised, 0 finding(s) left open"]
    assert hyps[0]["starter_query"]["kql"] == OLD


# --- a revision that the query check rejects

BROKEN = {"errors": [{"code": "KS142", "line": 2, "message": "The name 'Nope' does not refer to any known column."}],
          "columns": None, "tables": ["DeviceEvents"]}
FINE = {"errors": [], "columns": ["Timestamp"], "tables": ["DeviceEvents"]}


def parser(monkeypatch, answers):
    monkeypatch.setattr(g.kqlparse, "check", lambda kql, columns: answers(kql))


def test_a_rejected_revision_gets_one_repair_and_is_kept_when_that_clears_it(monkeypatch):
    parser(monkeypatch, lambda kql: BROKEN if "Nope" in kql else FINE)
    hyps, asked = [hunt()], []

    def fix(broken, haystack, tables, columns):
        asked.append([h["starter_query"]["kql"] for h in broken])
        broken[0]["starter_query"] = g.check_query(dict(broken[0]["starter_query"], kql=NEW), haystack, [], tables, columns)
        return ["#1: repaired"]
    notes = review.apply(hyps, [revision(kql=NEW + "\n| where Nope == 1")], HAY, TABLES, COLS, fix=fix)
    assert asked == [[NEW + "\n| where Nope == 1"]]
    assert hyps[0]["starter_query"]["kql"] == NEW and hyps[0]["review"]["revised"] is True
    assert notes == ["revision #1: repaired", "#1: revised (1 fixed, 0 left open)"]


def test_a_revision_still_rejected_after_its_repair_is_dropped_for_the_original(monkeypatch):
    parser(monkeypatch, lambda kql: BROKEN if "Nope" in kql else FINE)
    hyps = [hunt()]
    notes = review.apply(hyps, [revision(kql=NEW + "\n| where Nope == 1")], HAY, TABLES, COLS,
                         fix=lambda broken, *a: ["#1: no repair returned, original kept"])
    h = hyps[0]
    assert h["starter_query"]["kql"] == OLD and len(h["look_for"]) == 2
    assert h["review"]["revised"] is False and "did not pass the query check" in h["review"]["refused"]
    assert "'Nope'" in h["review"]["refused"] and h["review"]["findings"] == [finding(fixed=False)]
    assert notes[-1].startswith("#1: revision refused")


def test_a_revision_of_a_query_that_was_already_rejected_is_taken_even_if_still_rejected(monkeypatch):
    # nothing is lost by it, and the ordinary repair pass that follows gets the better starting point
    parser(monkeypatch, lambda kql: BROKEN)
    hyps = [hunt()]
    review.apply(hyps, [revision()], HAY, TABLES, COLS, fix=lambda broken, *a: [])
    assert hyps[0]["starter_query"]["kql"] == NEW and hyps[0]["review"]["revised"] is True


# --- the whole pass

def test_run_asks_once_and_applies_what_comes_back():
    hyps, prompts = [hunt()], []

    def ask(prompt):
        prompts.append(prompt)
        return [revision()], {"seconds": 12.5}
    notes = review.run(hyps, HAY, TABLES, COLS, ask=ask)
    assert len(prompts) == 1 and hyps[0]["starter_query"]["kql"] == NEW
    assert notes == ["#1: revised (1 fixed, 0 left open)", "review call took 12.5s"]


def test_run_makes_no_call_when_no_hunt_has_a_query():
    def ask(prompt):
        raise AssertionError("no call expected")
    assert review.run([dict(hunt(), starter_query={"kql": " "})], HAY, TABLES, COLS, ask=ask) == []


def test_run_keeps_the_hunts_as_written_when_the_call_fails():
    hyps = [hunt()]

    def ask(prompt):
        raise llm.LLMError("timed out after 600s")
    notes = review.run(hyps, HAY, TABLES, COLS, ask=ask)
    assert hyps[0]["starter_query"]["kql"] == OLD and "review" not in hyps[0]
    assert notes == ["review call failed, hunts sent as written: timed out after 600s"]


def test_run_can_add_a_note_for_the_reviewer_about_what_it_is_reading():
    prompts = []
    review.run([hunt()], HAY, TABLES, COLS, ask=lambda p: (prompts.append(p), ([], {}))[1], note="This one is a rule.")
    assert prompts[0].rstrip().endswith("This one is a rule.")
