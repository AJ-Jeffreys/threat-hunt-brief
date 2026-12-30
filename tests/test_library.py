from huntagent import library

TABLES = {"DeviceProcessEvents", "DeviceNetworkEvents"}
COLS = {"DeviceProcessEvents": ["Timestamp", "DeviceName", "FileName", "FolderPath", "ProcessCommandLine"],
        "DeviceNetworkEvents": ["Timestamp", "DeviceName", "RemoteIP", "RemoteUrl"]}
KQL = r'''let lookback = 7d;
DeviceProcessEvents
| where Timestamp > ago(lookback) and FolderPath has @"\AppData\"
| project Timestamp, DeviceName, FileName, FolderPath'''


def hunt(**kw):
    h = {"run_date": "2026-12-23", "rank": 3, "title": "LeaderboardCoup: coding-agent skill installs | drop an EXE",
         "lane": "Endpoint (MDE)", "priority": "medium", "confidence": "medium",
         "hypothesis": "If developers installed a poisoned skill, an agent runtime writes an EXE into AppData.",
         "attack": [{"id": "T1204.002", "name": "Malicious File"}, {"id": "T1059.001", "name": "PowerShell"}],
         "tables": ["DeviceProcessEvents"], "coverage": {"status": "gap", "note": "No detection covers agent runtimes."},
         "false_positives": ["Legitimate installers"],
         "sources": [{"id": "O7", "label": "OTX pulse: LeaderboardCoup", "url": "https://otx.alienvault.com/pulse/1"}],
         "starter_query": {"kql": KQL, "why_this_query": "Isolates EXE drops by agent runtimes.",
                           "logic": ["Scope to 7 days", "Keep AppData paths"], "tuning": ["Allowlist build tools"],
                           # stale: written by the old checker, which misread @"\AppData\"
                           "warnings": ["unbalanced quotes"]}}
    h.update(kw)
    return h


def test_slug_is_filename_safe_and_bounded():
    s = library.slug("NemesIIS post-exploitation on IIS/ASP.NET servers: w3wp.exe spawning non-compiler children, again")
    assert s == s.lower() and len(s) <= 60 and not s.endswith("-")
    assert all(c.isalnum() or c == "-" for c in s) and s.startswith("nemesiis-post-exploitation-on-iis-asp-net")


def test_hunt_file_is_pasteable_kql_with_the_context_in_comments():
    path, text = library.render_hunt(hunt(), TABLES, COLS)
    assert path == "2026-12/2026-12-23_3_leaderboardcoup-coding-agent-skill-installs-drop-an-exe.kql"
    header, _, query = text.partition(KQL)
    assert query.strip() == ""                                    # the query is the last thing in the file, verbatim
    assert all(ln.startswith("//") for ln in header.splitlines() if ln.strip())
    for needle in ("2026-12-23 #3", "Endpoint (MDE)", "T1204.002 Malicious File", "DeviceProcessEvents",
                   "Hunt Pack: gap", "If developers installed", "OTX pulse: LeaderboardCoup",
                   "https://otx.alienvault.com/pulse/1", "Isolates EXE drops", "Allowlist build tools",
                   "Legitimate installers", "not executed"):
        assert needle in header, needle


def test_static_check_in_the_file_comes_from_the_current_checker_not_the_stored_warning():
    _, text = library.render_hunt(hunt(), TABLES, COLS)
    assert "Static check: clean" in text and "unbalanced" not in text


def test_long_comment_lines_are_wrapped_and_newlines_cannot_escape_the_comment():
    _, text = library.render_hunt(hunt(hypothesis="word " * 80 + "\nDeviceProcessEvents | take 1"), TABLES, COLS)
    header = text.partition(KQL)[0]
    assert all(ln.startswith("//") and len(ln) <= 110 for ln in header.splitlines() if ln.strip())


def test_export_writes_files_and_an_index_and_skips_hunts_without_a_query(tmp_path):
    hunts = [hunt(), hunt(run_date="2026-12-22", rank=1, title="Older hunt"),
             hunt(run_date="2026-10-28", rank=1, title="Before queries existed", starter_query=None)]
    assert library.export(hunts, tmp_path, TABLES, COLS) == 2
    files = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*.kql"))
    assert files == ["2026-12/2026-12-22_1_older-hunt.kql",
                     "2026-12/2026-12-23_3_leaderboardcoup-coding-agent-skill-installs-drop-an-exe.kql"]
    index = (tmp_path / "INDEX.md").read_text()
    assert index.index("2026-12-23") < index.index("2026-12-22")                 # newest first
    assert "(2026-12/2026-12-22_1_older-hunt.kql)" in index and "T1204.002" in index and "| gap |" in index
    assert "installs \\| drop" in index                                           # a | in a title can't break the table
    assert "Before queries existed" not in index


def test_export_is_idempotent(tmp_path):
    library.export([hunt()], tmp_path, TABLES, COLS)
    before = {p: p.read_text() for p in tmp_path.rglob("*") if p.is_file()}
    assert library.export([hunt()], tmp_path, TABLES, COLS) == 1
    assert {p: p.read_text() for p in tmp_path.rglob("*") if p.is_file()} == before


def test_index_groups_hunts_by_technique(tmp_path):
    library.export([hunt(), hunt(run_date="2026-12-22", rank=1, title="Older hunt")], tmp_path, TABLES, COLS)
    by_tech = (tmp_path / "INDEX.md").read_text().split("## By technique")[1]
    line = next(ln for ln in by_tech.splitlines() if "T1204.002" in ln)
    assert "2 hunts" in line and "2026-12-23 #3" in line and "2026-12-22 #1" in line


# --- queries stored before the gate fix carry a placeholder where an internal address was

def test_legacy_placeholder_for_an_internal_address_is_put_back():
    q = 'DeviceNetworkEvents\n| where RemoteIP == "UNVERIFIED_IOC_REMOVED"\n| project Timestamp, DeviceName, RemoteIP'
    h = hunt(starter_query={"kql": q, "why_this_query": "w", "logic": [], "tuning": []},
             _grounding=["redacted ungrounded ipv4 in text: 169.254.169.254",
                         "redacted ungrounded ipv4 in query: 169.254.169.254"])
    _, text = library.render_hunt(h, TABLES, COLS)
    assert 'RemoteIP == "169.254.169.254"' in text and "UNVERIFIED_IOC_REMOVED" not in text


def test_placeholder_stays_when_the_removed_value_was_a_real_indicator_or_is_ambiguous():
    q = 'DeviceNetworkEvents\n| where RemoteIP == "UNVERIFIED_IOC_REMOVED"\n| project Timestamp, DeviceName, RemoteIP'
    for notes in (["redacted ungrounded ipv4 in query: 45.9.148.3"],
                  ["redacted ungrounded ipv4 in query: 127.0.0.1", "redacted ungrounded ipv4 in query: 10.0.0.10"],
                  []):
        h = hunt(starter_query={"kql": q, "why_this_query": "w", "logic": [], "tuning": []}, _grounding=notes)
        assert "UNVERIFIED_IOC_REMOVED" in library.render_hunt(h, TABLES, COLS)[1]


def test_logic_steps_the_model_already_numbered_are_not_numbered_twice():
    h = hunt()
    h["starter_query"]["logic"] = ["1. Scope to 7 days", "2. Keep AppData paths", "Summarize"]
    _, text = library.render_hunt(h, TABLES, COLS)
    assert "// 1. Scope to 7 days" in text and "// 2. Keep AppData paths" in text and "// 3. Summarize" in text
    assert "1. 1." not in text


# --- detections nominated by the Friday roll-up

NOM = {"name": "IIS worker process spawning a shell", "severity": "high", "rationale": "Seen on three separate days.",
       "attack": [{"id": "T1505.003", "name": "Web Shell"}], "tables": ["DeviceProcessEvents"],
       "starter_query": {"kql": 'DeviceProcessEvents\n| where InitiatingProcessFileName =~ "w3wp.exe"'
                                "\n| project Timestamp, DeviceName, FileName",
                         "why_this_query": "w", "logic": ["l"], "tuning": ["t"], "warnings": []},
       "false_positives": ["app pools that shell out"],
       "validation_steps": ["Run over 30 days and count hits per server"]}
SRC = [{"hid": "H1", "run_date": "2026-12-07", "rank": 1, "title": "IIS worker spawning shells"},
       {"hid": "H4", "run_date": "2026-12-22", "rank": 2, "title": "Agentic IIS web shell"}]


def test_nomination_file_is_a_commented_kql_draft():
    path, text = library.render_nomination("2026-W52", NOM, SRC)
    assert path == library.nomination_path("2026-W52", NOM) == \
        "nominations/2026-W52_iis-worker-process-spawning-a-shell.kql"
    header, _, _ = text.partition("DeviceProcessEvents\n| where")
    assert text.rstrip().endswith("| project Timestamp, DeviceName, FileName")
    assert all(ln.startswith("//") for ln in header.splitlines() if ln.strip())
    for needle in ("IIS worker process spawning a shell", "2026-W52", "T1505.003 Web Shell",
                   # the rationale says "H1 and H4": the list has to say which hunts those were
                   "H1 · 2026-12-07 #1 IIS worker spawning shells", "H4 · 2026-12-22 #2", "Run over 30 days",
                   "app pools that shell out", "Seen on three separate days", "not executed"):
        assert needle in header, needle


def test_export_writes_nominations_and_lists_them_first_in_the_index(tmp_path):
    library.export([hunt()], tmp_path, TABLES, COLS, nominations=[("2026-W52", NOM, SRC)])
    assert (tmp_path / "nominations" / "2026-W52_iis-worker-process-spawning-a-shell.kql").exists()
    index = (tmp_path / "INDEX.md").read_text()
    assert "(nominations/2026-W52_iis-worker-process-spawning-a-shell.kql)" in index
    assert index.index("IIS worker process spawning a shell") < index.index("| Date |")


def test_index_has_no_nominations_section_before_the_first_roll_up(tmp_path):
    library.export([hunt()], tmp_path, TABLES, COLS)
    assert "nominat" not in (tmp_path / "INDEX.md").read_text().lower()


def test_rebuild_reads_hunts_and_emailed_nominations_from_the_database(tmp_path):
    from datetime import datetime, timezone
    from huntagent import state
    con = state.connect(tmp_path / "hunt.db")
    h = hunt()
    state.save_hypotheses(con, h.pop("run_date"), [h])
    now = datetime(2026, 12, 25, 15, 20, tzinfo=timezone.utc)
    state.record_rollup(con, "2026-W52", now, "sent", NOM["name"], {"nomination": NOM, "sources": SRC})
    state.record_rollup(con, "2026-W52", now, "dry", "A dry run nobody was sent", {"nomination": NOM, "sources": SRC})
    state.record_rollup(con, "2026-W51", now, "degraded", None, {})
    assert library.rebuild(con, tmp_path / "lib", TABLES, COLS) == 1
    assert [p.name for p in (tmp_path / "lib" / "nominations").iterdir()] == [
        "2026-W52_iis-worker-process-spawning-a-shell.kql"]
    assert len(list((tmp_path / "lib").rglob("2026-12-23_3_*.kql"))) == 1



def test_rebuild_drops_files_it_wrote_for_a_title_or_nomination_that_a_resend_replaced(tmp_path):
    library.export([hunt()], tmp_path, TABLES, COLS, nominations=[("2026-W52", NOM, SRC)])
    stale_hunt = tmp_path / "2026-12" / "2026-12-23_3_title-before-the-resend.kql"
    stale_nom = tmp_path / "nominations" / "2026-W52_first-choice.kql"
    mine = [tmp_path / "nominations" / "my-notes.kql", tmp_path / "tuned-by-hand.kql", tmp_path / "2026-12" / "notes.md"]
    for p in [stale_hunt, stale_nom, *mine]:
        p.write_text("x")
    library.export([hunt()], tmp_path, TABLES, COLS, nominations=[("2026-W52", NOM, SRC)])
    assert not stale_hunt.exists() and not stale_nom.exists()
    assert all(p.exists() for p in mine)                     # only files in the library's own naming are touched
    assert (tmp_path / "nominations" / "2026-W52_iis-worker-process-spawning-a-shell.kql").exists()
    assert len(list((tmp_path / "2026-12").glob("2026-12-23_3_*.kql"))) == 1


# --- 3.0: files and index carry the parser's verdict when it is installed

def test_a_library_file_names_the_parser_when_the_parser_checked_it(monkeypatch):
    monkeypatch.setattr(library.grounding.kqlparse, "check", lambda kql, columns: {"errors": [], "columns": []})
    _, text = library.render_hunt(hunt(), TABLES, COLS)
    assert "Query check (Microsoft's KQL parser): clean" in text and "not executed" in text


def test_a_library_file_quotes_parser_errors(monkeypatch):
    err = {"code": "KS142", "line": 4, "message": "The name 'Nope' does not refer to any known column."}
    monkeypatch.setattr(library.grounding.kqlparse, "check", lambda kql, columns: {"errors": [err], "columns": None})
    _, text = library.render_hunt(hunt(), TABLES, COLS)
    assert "Query check (Microsoft's KQL parser): line 4: The name 'Nope'" in text


def test_the_whole_library_is_parsed_in_one_batch(monkeypatch, tmp_path):
    batches = []
    monkeypatch.setattr(library.kqlparse, "check_many", lambda queries, columns: batches.append(list(queries)))
    hunts = [hunt(), dict(hunt(), rank=1, title="Another hunt")]
    library.export(hunts, tmp_path, TABLES, COLS)
    assert batches == [[library.query_of(h) for h in hunts]]


# --- 3.0 stage 2: a file says so when its query ran on the local engine

def on_engine(monkeypatch, answer):
    monkeypatch.setattr(library.grounding.kqlparse, "check", lambda kql, columns: {"errors": [], "columns": []})
    monkeypatch.setattr(library.grounding.kusto, "run", lambda kql: answer)


def test_a_library_file_says_when_its_query_ran_on_the_engine(monkeypatch):
    on_engine(monkeypatch, {"error": None, "columns": []})
    _, text = library.render_hunt(hunt(), TABLES, COLS)
    assert "Query check (run on a local Kusto engine, empty tables): clean" in text
    assert "never on real data" in text and "not executed" not in text


def test_a_library_file_quotes_what_the_engine_rejected_and_does_not_call_it_run(monkeypatch):
    on_engine(monkeypatch, {"error": "Relop semantic error: SEM0420: Regex pattern is ill-formed: ([", "columns": None})
    _, text = library.render_hunt(hunt(), TABLES, COLS)
    assert "Query check (run on a local Kusto engine, empty tables): Relop semantic error: SEM0420" in text
    assert "not executed" in text and "never on real data" not in text


def test_a_nomination_file_carries_the_stage_its_query_reached():
    nom = {"name": "IIS worker process spawning a shell", "severity": "high",
           "starter_query": {"kql": "DeviceProcessEvents | take 1", "check": "engine", "rejected": False, "warnings": []}}
    _, text = library.render_nomination("2026-W52", nom, [])
    assert "Query check (run on a local Kusto engine, empty tables): clean" in text
    assert "never on real data" in text and "not executed" not in text
    nom["starter_query"].update(check="parser")
    assert "not executed" in library.render_nomination("2026-W52", nom, [])[1]


def test_the_index_says_no_query_has_run_on_real_data():
    index = library.render_index([hunt()], TABLES, COLS)
    assert "never run on real data" in index and "not executed" not in index


# --- 3.0 stage 3: a file carries what the planted-row test showed on the day

def comments(text):
    """A file's comment lines as one line of text, so a wrapped sentence can be looked for whole."""
    return " ".join(line[2:].strip() for line in text.splitlines() if line.startswith("//"))


PLANTED = {"verdict": "matched_both", "tested": "2026-12-24",
           "attack": {"story": "On ws-01, w3wp.exe started cmd.exe.", "rows": 12, "matched": 1},
           "benign": {"story": "On web-02, w3wp.exe ran a PDF converter.", "rows": 4, "matched": 1}}


def test_a_library_file_records_the_planted_row_test(monkeypatch):
    on_engine(monkeypatch, {"error": None, "columns": []})
    h = hunt()
    h["starter_query"] = dict(h["starter_query"], planted=PLANTED)
    _, text = library.render_hunt(h, TABLES, COLS)
    assert ("Planted-row test (2026-12-24): matched the planted attack (1 result row from 12 planted rows) and also the "
            "benign lookalike (1 result row). The rows are synthetic and model-written" in comments(text))
    assert "//   attack rows: On ws-01, w3wp.exe started cmd.exe." in text
    assert "//   benign rows: On web-02, w3wp.exe ran a PDF converter." in text
    assert "run only on empty tables and on synthetic test rows, never on real data" in text
    assert text.index("Planted-row test") < text.index("Generated by hunt-agent")


def test_a_library_file_without_a_planted_test_is_as_before(monkeypatch):
    on_engine(monkeypatch, {"error": None, "columns": []})
    _, text = library.render_hunt(hunt(), TABLES, COLS)
    assert "Planted-row" not in text and "run only on empty tables, never on real data" in text


def test_a_nomination_file_records_the_planted_row_test():
    nom = {"name": "IIS worker process spawning a shell", "severity": "high",
           "starter_query": {"kql": "DeviceProcessEvents | take 1", "check": "engine", "rejected": False, "warnings": [],
                             "planted": dict(PLANTED, verdict="missed", benign=None,
                                             attack=dict(PLANTED["attack"], matched=0))}}
    _, text = library.render_nomination("2026-W52", nom, [])
    assert ("Planted-row test (2026-12-24): did not match the planted attack (0 result rows from 12 planted rows)"
            in comments(text))
    assert "benign rows" not in text and "synthetic test rows, never on real data" in text



# --- 3.0 detection kit: the draft file carries the rule sheet

def test_a_nomination_file_carries_the_rule_settings_in_comments():
    from huntagent import readiness
    nom = dict(NOM, rule={"frequency": "12h", "tactic": "Persistence", "techniques": ["T1505.003"],
                          "alert_title": "Shell from {{DeviceName}}", "alert_description": "A server process\nstarted a shell.",
                          "recommended_actions": ["Isolate the device."]})
    nom["readiness"] = readiness.check(nom, {"errors": [], "columns": ["Timestamp", "DeviceName"],
                                             "tables": ["DeviceProcessEvents"], "operators": ["where"], "windows": []})
    _, text = library.render_nomination("2026-W52", nom, SRC)
    header = comments(text.partition("DeviceProcessEvents\n| where")[0])
    assert "Rule sheet, in the order of Defender's custom detection wizard" in header
    assert "Frequency: Every 12 hours" in header and "Alert title: Shell from {{DeviceName}}" in header
    assert "Readiness: NOT rule-ready yet: does not return ReportId" in header
    assert "Description: A server process started a shell." in header          # a line break cannot end the comment
    assert "Rule sheet" not in library.render_nomination("2026-W52", NOM, SRC)[1]   # a draft from before the kit


# --- the logic audit of 2026-12-28: the library file carries what the card now carries

def test_a_hunt_file_says_what_is_left_to_the_analyst_and_what_the_hunt_cannot_see():
    _, text = library.render_hunt(hunt(follow_up=["DeviceNetworkEvents: pivot on DeviceName."],
                                       blind_spots=["File reads are not logged."]), TABLES, COLS)
    assert "// Follow up by hand (not in this query):" in text and "// - DeviceNetworkEvents: pivot on DeviceName." in text
    assert "// What this hunt cannot see:" in text and "// - File reads are not logged." in text
    assert text.index("Likely false positives") < text.index("Follow up by hand") < text.index("What this hunt cannot see")


def test_a_hunt_file_lists_what_the_logic_check_finds_in_the_query_as_it_stands(monkeypatch):
    from huntagent import grounding
    monkeypatch.setattr(grounding, "inspect", lambda kql, tables, columns: {
        "check": "parser", "rejected": False, "warnings": [], "problems": [], "reads": ["DeviceProcessEvents"],
        "logic_check": ["line 3: excludes by file name alone", "line 9: counted in fixed 1h bins"]})
    _, text = library.render_hunt(hunt(), TABLES, COLS)
    assert "// Logic check (2 to fix or accept before relying on this query):" in text
    assert "// - line 3: excludes by file name alone" in text and "// - line 9: counted in fixed 1h bins" in text


def test_a_hunt_file_with_nothing_new_to_say_reads_as_it_did():
    _, text = library.render_hunt(hunt(), TABLES, COLS)
    assert "Follow up" not in text and "cannot see" not in text and "Logic check" not in text and "Reviewed" not in text


def test_a_hunt_file_says_what_the_review_fixed_and_what_it_left_open():
    review = {"revised": True, "findings": [
        {"severity": "high", "problem": "The allowlist was by name alone.", "fixed": True, "note": "Tied to the folder."},
        {"severity": "medium", "problem": "COM abuse has no telemetry.", "fixed": False, "note": "Named as a blind spot."}]}
    _, text = library.render_hunt(hunt(review=review), TABLES, COLS)
    assert "// Reviewed before sending: 1 logic fault fixed, 1 left open" in text
    assert "// - Open: COM abuse has no telemetry. Named as a blind spot." in text
    assert "The allowlist was by name alone." not in text          # what was fixed is no longer in the query


def test_a_nomination_file_carries_its_blind_spots_and_logic_findings():
    nom = {"name": "X", "severity": "high", "rationale": "r", "attack": [], "tables": ["DeviceProcessEvents"],
           "false_positives": ["fp"], "validation_steps": ["v"], "blind_spots": ["Renamed tools."],
           "starter_query": {"kql": KQL, "why_this_query": "w", "logic": ["l"], "tuning": ["t"], "check": "parser",
                             "warnings": [], "logic_check": ["line 3: excludes by file name alone"]}}
    _, text = library.render_nomination("2026-W53", nom, [])
    assert "// What this rule cannot see:" in text and "// - Renamed tools." in text
    assert "// Logic check (1 to fix or accept before relying on this query):" in text
