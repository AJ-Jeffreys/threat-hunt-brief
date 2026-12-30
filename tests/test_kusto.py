import pytest

from huntagent import kusto

SCHEMA = {"DeviceProcessEvents": {"Timestamp": "datetime", "FileName": "string", "ProcessId": "long"},
          "EmailEvents": {"Timestamp": "datetime", "Subject": "string"}}
OK_VERSION = (200, {"Tables": [{"Columns": [{"ColumnName": "BuildVersion"}], "Rows": [["1.0.9853.36774"]]}]})
BAD_COLUMN = (400, {"error": {"message": "Request is invalid and cannot be executed.",
                              "@message": "Request is invalid and cannot be processed: Semantic error: SEM0100: "
                                          "'where' operator: Failed to resolve column or scalar expression named 'Nope'"}})


class Docker:
    """Stands in for the docker CLI: records every call, answers from a table of return codes."""

    def __init__(self, image=True, network=True, run_ok=True):
        self.calls, self.image, self.network, self.run_ok = [], image, network, run_ok

    def __call__(self, *args):
        self.calls.append(args)
        if args[:2] == ("image", "inspect"):
            return (0 if self.image else 1), "", "No such image"
        if args[:2] == ("network", "inspect"):
            return (0 if self.network else 1), "", ""
        if args[0] == "run":
            return (0 if self.run_ok else 125), "abc123", "docker: boom"
        if args[0] == "inspect":
            return 0, "172.21.0.2\n", ""
        return 0, "", ""

    def did(self, *prefix):
        return [c for c in self.calls if c[:len(prefix)] == prefix]


class Http:
    def __init__(self, ready_after=0, queries=None, create=(200, {})):
        self.calls, self.ready_after, self.queries, self.create = [], ready_after, queries or {}, create

    def __call__(self, url, body, timeout):
        self.calls.append((url, body))
        csl = body["csl"]
        if csl == ".show version":
            if len([c for c in self.calls if c[1]["csl"] == csl]) <= self.ready_after:
                raise OSError("connection refused")
            return OK_VERSION
        if csl.startswith(".create tables"):
            return self.create
        answer = self.queries.get(csl, (200, {"Tables": [{"Columns": [{"ColumnName": "Timestamp"},
                                                                      {"ColumnName": "FileName"}], "Rows": []}]}))
        if isinstance(answer, Exception):
            raise answer
        return answer

    def sent(self, path):
        return [b["csl"] for u, b in self.calls if u.endswith(path)]


def engine(docker=None, http=None):
    return kusto.Engine(docker=docker or Docker(), http=http or Http(), sleep=lambda s: None)


def test_start_runs_the_pinned_image_isolated_and_creates_every_table():
    d, h = Docker(), Http()
    e = engine(d, h)
    assert e.start(SCHEMA) is True
    run = d.did("run")[0]
    assert kusto.IMAGE in run and "@sha256:" in kusto.IMAGE            # a pinned build, never :latest
    assert "ACCEPT_EULA=Y" in run and "--rm" in run and "-d" in run
    assert run[run.index("--network") + 1] == kusto.NETWORK
    assert run[run.index("-m") + 1] == kusto.MEMORY
    assert "-p" not in run and "--publish" not in run                   # no port on the host
    created = h.sent("/v1/rest/mgmt")[-1]
    assert created.startswith(".create tables ")
    assert "DeviceProcessEvents (['Timestamp']: datetime, ['FileName']: string, ['ProcessId']: long)" in created
    assert "EmailEvents (['Timestamp']: datetime, ['Subject']: string)" in created
    assert "1.0.9853.36774" in e.status()


def test_the_network_is_created_internal_when_it_does_not_exist():
    d = Docker(network=False)
    engine(d).start(SCHEMA)
    assert d.did("network", "create") == [("network", "create", "--internal", kusto.NETWORK)]
    assert not Docker().did("network", "create")


def test_a_container_left_by_a_killed_run_is_removed_before_starting():
    d = Docker()
    engine(d).start(SCHEMA)
    assert d.calls.index(("rm", "-f", kusto.NAME)) < d.calls.index(d.did("run")[0])


def test_an_image_that_was_never_pulled_is_not_downloaded_in_the_middle_of_a_run():
    d = Docker(image=False)
    e = engine(d)
    assert e.start(SCHEMA) is False
    assert not d.did("run") and "docker pull" in e.broken


def test_no_typed_schema_means_no_engine():
    d = Docker()
    assert engine(d).start({"T": ["A"]}) is False and d.calls == []


def test_it_waits_for_the_engine_to_answer():
    h = Http(ready_after=3)
    assert engine(http=h).start(SCHEMA) is True
    assert h.sent("/v1/rest/mgmt").count(".show version") == 4


def test_an_engine_that_never_answers_is_stopped_and_reported():
    d = Docker()
    e = kusto.Engine(docker=d, http=Http(ready_after=10 ** 6), sleep=lambda s: None, ready_tries=5)
    assert e.start(SCHEMA) is False
    assert "did not answer" in e.broken and d.calls[-1] == ("rm", "-f", kusto.NAME)
    assert e.run("DeviceProcessEvents | take 1") is None


def test_a_container_that_will_not_start_is_reported_with_docker_s_words():
    e = engine(Docker(run_ok=False))
    assert e.start(SCHEMA) is False and "boom" in e.broken


def test_a_query_that_executes_reports_the_columns_it_returns():
    e = engine()
    e.start(SCHEMA)
    assert e.run("DeviceProcessEvents | project Timestamp, FileName") == {"error": None,
                                                                         "columns": ["Timestamp", "FileName"]}


def test_a_query_the_engine_rejects_reports_the_engine_s_reason_without_the_boilerplate():
    q = "DeviceProcessEvents | where Nope == 1"
    e = engine(http=Http(queries={q: BAD_COLUMN}))
    e.start(SCHEMA)
    assert e.run(q) == {"error": "Semantic error: SEM0100: 'where' operator: Failed to resolve column or scalar "
                                 "expression named 'Nope'", "columns": None}


def test_queries_go_to_the_query_endpoint_with_a_server_side_time_limit():
    h = Http()
    e = engine(http=h)
    e.start(SCHEMA)
    e.run("DeviceProcessEvents | take 1")
    url, body = h.calls[-1]
    assert url == "http://172.21.0.2:8080/v1/rest/query" and body["db"] == kusto.DB
    assert body["properties"]["Options"]["servertimeout"] == kusto.SERVER_TIMEOUT


def test_a_query_is_run_once():
    h = Http()
    e = engine(http=h)
    e.start(SCHEMA)
    e.run("DeviceProcessEvents | take 1")
    e.run("DeviceProcessEvents | take 1")
    assert h.sent("/v1/rest/query") == ["DeviceProcessEvents | take 1"]


def test_a_query_that_times_out_is_that_query_s_problem_not_the_engine_s():
    slow = "DeviceProcessEvents | take 2"
    e = engine(http=Http(queries={slow: TimeoutError("timed out")}))
    e.start(SCHEMA)
    assert "did not finish" in e.run(slow)["error"]
    assert e.run("DeviceProcessEvents | take 1")["error"] is None


def test_an_engine_that_goes_away_mid_run_stops_answering_instead_of_guessing():
    gone = "DeviceProcessEvents | take 3"
    d = Docker()
    e = engine(d, Http(queries={gone: ConnectionRefusedError("refused")}))
    e.start(SCHEMA)
    assert e.run(gone) is None and e.broken
    assert e.run("DeviceProcessEvents | take 1") is None
    assert d.calls[-1] == ("rm", "-f", kusto.NAME)


def test_before_start_and_after_stop_there_is_no_answer():
    d = Docker()
    e = engine(d)
    assert e.run("DeviceProcessEvents | take 1") is None
    e.start(SCHEMA)
    e.stop()
    assert e.run("DeviceProcessEvents | take 1") is None
    assert d.calls[-1] == ("rm", "-f", kusto.NAME)


def test_a_query_that_reads_from_outside_is_not_run_because_the_engine_has_no_network():
    h = Http()
    e = engine(http=h)
    e.start(SCHEMA)
    for q in ('externaldata(x: string)[@"https://example.com/iocs.csv"] | take 1',
              'DeviceProcessEvents | join (external_table("Iocs")) on FileName',
              'cluster("help").database("Samples").StormEvents | take 1',
              "DeviceProcessEvents | evaluate http_request('https://example.com')"):
        assert e.run(q) is None
    assert h.sent("/v1/rest/query") == []
    assert e.run("DeviceProcessEvents | take 1")["error"] is None       # and the engine is still there


def test_a_session_starts_nothing_until_a_query_needs_running():
    d = Docker()
    with kusto.session(SCHEMA, "daily", engine(d)):
        assert d.calls == []
    assert d.calls == [] and kusto.status() == "not started"


def test_a_session_starts_the_engine_for_the_first_query_and_always_removes_it():
    d = Docker()
    e = engine(d)
    assert kusto.run("DeviceProcessEvents | take 1") is None
    with pytest.raises(RuntimeError):
        with kusto.session(SCHEMA, "daily", e):
            assert kusto.run("DeviceProcessEvents | take 1")["error"] is None
            assert kusto.run("DeviceProcessEvents | take 2")["error"] is None
            raise RuntimeError("the run crashed")
    assert len(d.did("run")) == 1
    assert kusto.run("DeviceProcessEvents | take 1") is None
    assert d.calls[-1] == ("rm", "-f", kusto.NAME)
    assert "1.0.9853.36774" in kusto.status()                    # what the run used, for its log line


def test_a_session_whose_engine_cannot_start_still_runs_the_block_and_does_not_try_again():
    d = Docker(image=False)
    with kusto.session(SCHEMA, "daily", engine(d)):
        assert kusto.run("DeviceProcessEvents | take 1") is None
        assert kusto.run("DeviceProcessEvents | take 2") is None
    assert len(d.did("image", "inspect")) == 1
    assert "docker pull" in kusto.status()


def test_each_job_gets_its_own_container_so_two_jobs_never_remove_each_other_s(monkeypatch):
    names = []

    def docker(*args):
        if args[0] == "run":
            names.append(args[args.index("--name") + 1])
        return Docker()(*args)
    monkeypatch.setattr(kusto, "_docker", docker)
    monkeypatch.setattr(kusto, "_http", Http())
    for job in ("daily", "rollup"):
        with kusto.session(SCHEMA, job):
            kusto.run("DeviceProcessEvents | take 1")
    assert names == ["huntagent-kusto-daily", "huntagent-kusto-rollup"]


def test_a_multi_line_engine_error_becomes_one_line_of_bounded_length():
    q = "DeviceProcessEvents | take 9"
    msg = "Request is invalid and cannot be processed: Syntax error:\n  SYN0002: bad\tthing " + "x" * 900
    e = engine(http=Http(queries={q: (400, {"error": {"@message": msg}})}))
    e.start(SCHEMA)
    err = e.run(q)["error"]
    assert err.startswith("Syntax error: SYN0002: bad thing x") and "\n" not in err and len(err) <= 400


# --- 3.0 stage 3: run a query on planted rows, in a scratch database of its own

KQL = "DeviceProcessEvents | where FileName == 'cmd.exe'"
ROWS = {"DeviceProcessEvents": [{"Timestamp": "2026-12-24T14:00:00Z", "FileName": "cmd.exe", "ProcessId": "42"},
                                {"Timestamp": "2026-12-24T14:01:00Z", "FileName": 'a "quoted"\nname.exe'}],
        "EmailEvents": [{"Subject": "hello"}]}


class Planting(Http):
    """An engine that answers a query in the scratch database with `matched` rows."""

    def __init__(self, matched=2, ingest=(200, {}), scratch=(200, {}), query=None, **kw):
        super().__init__(**kw)
        self.matched, self.ingest, self.scratch, self.query = matched, ingest, scratch, query

    def __call__(self, url, body, timeout):
        csl, db = body["csl"], body["db"]
        if csl.startswith(".ingest inline"):
            self.calls.append((url, body))
            return self.ingest
        if csl.startswith(".create database"):
            self.calls.append((url, body))
            return self.scratch
        if url.endswith("/v1/rest/query") and db == kusto.SCRATCH:
            self.calls.append((url, body))
            if isinstance(self.query, Exception):
                raise self.query
            return self.query or (200, {"Tables": [{"Columns": [{"ColumnName": "FileName"}],
                                                    "Rows": [["cmd.exe"]] * self.matched}]})
        return super().__call__(url, body, timeout)

    def commands(self):
        return [(b["db"], b["csl"].split("\n")[0]) for u, b in self.calls if u.endswith("/v1/rest/mgmt")][2:]


def started(http):
    e = engine(http=http)
    assert e.start(SCHEMA)
    return e


def test_run_on_plants_the_rows_in_a_scratch_database_runs_there_and_drops_it():
    h = Planting(matched=2)
    assert started(h).run_on(KQL, ROWS) == {"error": None, "matched": 2}
    assert h.commands() == [
        (kusto.DB, f".drop database {kusto.SCRATCH} ifexists"),
        (kusto.DB, f".create database {kusto.SCRATCH} volatile"),
        (kusto.SCRATCH, kusto.create_tables(SCHEMA)),
        (kusto.SCRATCH, '.ingest inline into table DeviceProcessEvents with (format="multijson") <|'),
        (kusto.SCRATCH, '.ingest inline into table EmailEvents with (format="multijson") <|'),
        (kusto.DB, f".drop database {kusto.SCRATCH} ifexists")]
    url, body = [c for c in h.calls if c[0].endswith("/v1/rest/query")][-1]
    assert body["db"] == kusto.SCRATCH and body["csl"] == KQL
    assert body["properties"]["Options"]["servertimeout"] == kusto.SERVER_TIMEOUT


def test_rows_are_sent_one_json_object_a_line():
    h = Planting()
    started(h).run_on(KQL, ROWS)
    sent = [b["csl"] for u, b in h.calls if b["csl"].startswith(".ingest inline into table DeviceProcessEvents")][0]
    lines = sent.split("\n")[1:]
    assert [kusto.json.loads(line) for line in lines] == ROWS["DeviceProcessEvents"] and len(lines) == 2


def test_the_empty_tables_are_never_written_to_and_still_answer_as_empty():
    h = Planting()
    e = started(h)
    e.run_on(KQL, ROWS)
    assert all(b["db"] == kusto.SCRATCH for u, b in h.calls if b["csl"].startswith(".ingest"))
    assert e.run(KQL) == {"error": None, "columns": ["Timestamp", "FileName"]}
    assert [b["db"] for u, b in h.calls if u.endswith("/v1/rest/query")] == [kusto.SCRATCH, kusto.DB]


def test_a_planted_run_is_never_answered_from_memory():
    h = Planting()
    e = started(h)
    e.run(KQL)
    e.run_on(KQL, ROWS)
    e.run_on(KQL, {"EmailEvents": [{"Subject": "other"}]})
    assert [b["db"] for u, b in h.calls if u.endswith("/v1/rest/query")] == [kusto.DB, kusto.SCRATCH, kusto.SCRATCH]


def test_rows_for_a_table_the_schema_does_not_have_are_not_sent():
    h = Planting()
    started(h).run_on(KQL, {"Robert'); .drop database NetDefaultDB; --": [{"a": "b"}], "EmailEvents": [{"Subject": "x"}]})
    assert [csl for db, csl in h.commands() if csl.startswith(".ingest")] == [
        '.ingest inline into table EmailEvents with (format="multijson") <|']


def test_rows_that_will_not_load_are_an_error_and_the_scratch_database_is_still_dropped():
    h = Planting(ingest=(400, {"error": {"@message": "Request is invalid and cannot be processed: bad json"}}))
    assert started(h).run_on(KQL, ROWS) == {"error": "could not load rows into DeviceProcessEvents: bad json", "matched": None}
    assert h.commands()[-1] == (kusto.DB, f".drop database {kusto.SCRATCH} ifexists")
    assert not [c for c in h.calls if c[0].endswith("/v1/rest/query")]


def test_a_scratch_database_that_cannot_be_made_is_an_error():
    h = Planting(scratch=(400, {"error": {"@message": "no room"}}))
    assert started(h).run_on(KQL, ROWS) == {"error": "could not prepare the test tables: no room", "matched": None}


def test_a_query_that_fails_or_times_out_on_the_rows_says_so():
    h = Planting(query=BAD_COLUMN)
    assert "Failed to resolve" in started(h).run_on(KQL, ROWS)["error"]
    h = Planting(query=TimeoutError())
    assert started(h).run_on(KQL, ROWS) == {"error": f"the query did not finish in {kusto.QUERY_TIMEOUT_S} seconds",
                                            "matched": None}


def test_run_on_has_no_answer_without_an_engine_or_for_a_query_that_reads_from_outside():
    assert engine().run_on(KQL, ROWS) is None
    h = Planting()
    assert started(h).run_on("externaldata(x:string)['https://a.example/x.csv']", ROWS) is None
    assert not [c for c in h.calls if c[1]["csl"].startswith(".create database")]


def test_run_on_starts_a_waiting_engine_and_an_engine_that_goes_away_stops_answering():
    h = Planting(matched=1)
    e = engine(http=h)
    e.later(SCHEMA)
    assert e.run_on(KQL, ROWS) == {"error": None, "matched": 1}
    d = Docker()
    gone = engine(d, Planting(query=ConnectionResetError("reset")))
    gone.start(SCHEMA)
    assert gone.run_on(KQL, ROWS) is None and "stopped answering" in gone.status()
    assert d.did("rm", "-f")[-1] == ("rm", "-f", kusto.NAME)


def test_the_session_s_run_on_goes_to_its_engine_and_is_none_outside_one():
    assert kusto.run_on(KQL, ROWS) is None
    h = Planting(matched=3)
    with kusto.session(SCHEMA, "test", engine=engine(http=h)):
        assert kusto.run_on(KQL, ROWS) == {"error": None, "matched": 3}
    assert kusto.run_on(KQL, ROWS) is None


# --- the real emulator, when its image is on this machine (python3 tools/emulator.py)

@pytest.mark.real_engine
@pytest.mark.skipif(not kusto.available(), reason="Kusto emulator image not on this machine")
def test_end_to_end_the_real_engine_runs_queries_isolated_and_is_removed_afterwards():
    e = kusto.Engine(name="huntagent-kusto-test")
    try:
        assert e.start(SCHEMA) is True
        assert e.run("DeviceProcessEvents | where FileName has 'x' | project Timestamp, FileName") == {
            "error": None, "columns": ["Timestamp", "FileName"]}
        assert "Regex pattern is ill-formed" in e.run('DeviceProcessEvents | where FileName matches regex "(["')["error"]
        assert "Failed to resolve" in e.run("DeviceProcessEvents | where Nope == 1")["error"]
        _, out, _ = kusto._docker("inspect", "-f", "{{json .NetworkSettings.Ports}}", e.name)
        assert "HostPort" not in out                                        # nothing published on the host
        _, out, _ = kusto._docker("network", "inspect", "-f", "{{.Internal}}", kusto.NETWORK)
        assert out.strip() == "true"                                        # and no route out
    finally:
        e.stop()
    assert kusto._docker("inspect", e.name)[0] != 0

@pytest.mark.real_engine
@pytest.mark.skipif(not kusto.available(), reason="Kusto emulator image not on this machine")
def test_end_to_end_the_real_engine_finds_planted_rows_and_keeps_its_empty_tables_empty():
    e = kusto.Engine(name="huntagent-kusto-test")
    count = "DeviceProcessEvents | where Timestamp > ago(1d) and FileName =~ 'CMD.EXE' | summarize n = count() | where n > 0"
    rows = {"DeviceProcessEvents": [{"Timestamp": kusto.time.strftime("%Y-%m-%dT%H:%M:%SZ", kusto.time.gmtime()),
                                     "FileName": "cmd.exe", "ProcessId": "4242"}],
            "EmailEvents": [{"Subject": 'quotes " and \\ backslashes | pipes ; and <| markers'}]}
    try:
        assert e.start(SCHEMA) is True
        assert e.run_on(count, rows) == {"error": None, "matched": 1}
        assert e.run_on("EmailEvents | where Subject has 'markers' and Subject has 'backslashes'", rows)["matched"] == 1
        assert e.run_on(count, {"DeviceProcessEvents": [{"FileName": "notepad.exe"}]}) == {"error": None, "matched": 0}
        assert e.run_on("DeviceProcessEvents | where ProcessId == 4242", rows)["matched"] == 1      # text became a long
        status, out = e._http(f"{e._url}/v1/rest/query", {"db": kusto.DB, "csl": "DeviceProcessEvents | count"}, 30)
        assert out["Tables"][0]["Rows"] == [[0]]                           # the first-stage tables never get a row
        status, out = e._mgmt(".show databases | project DatabaseName")
        assert [r[0] for r in out["Tables"][0]["Rows"]] == [kusto.DB]       # and the scratch database is gone
    finally:
        e.stop()
