"""A real Kusto engine for the length of one run: Microsoft's Kusto emulator in Docker.

The parser (kqlparse.py) says whether a query is valid KQL for the documented
tables. The engine goes one step further and executes it, here against tables
that have the Defender schema and no rows. That catches what only an engine
checks, such as an ill-formed regex or an impossible datetime literal, and it
is where planted test rows will go.

It still is not Advanced Hunting: a query that runs here has run on the same
query engine with the same schema, not in a tenant and not against real data.

The emulator is free under Microsoft's licence terms for the Azure Data
Explorer emulator (https://aka.ms/adx.emulator.license), which the container
makes you accept with ACCEPT_EULA=Y: whoever pulls and runs the image accepts
them, so read them first. The terms rule out a live operating environment,
commercial, non-profit or revenue-generating use, and disclosing benchmark
results.

The container runs model-written queries, so it gets no route to the internet
(an --internal Docker network, reached from the host by container address, no
published port), a memory cap, and a server-side time limit per query. A query
that reads from outside (externaldata, another cluster) is therefore not run
here at all. The container starts when a run has its first query to execute
and is removed when the run ends. The image is pinned by digest and is never
pulled by a run:

    python3 tools/emulator.py            (says what is missing and how to get it)

Everything here is optional: no Docker, no image or no answer means every call
returns None and the run carries on with the parser's verdict alone.
"""

import json
import logging
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from contextlib import contextmanager

from . import schema

log = logging.getLogger("huntagent.kusto")

# build 1.0.9853.36774 of 2026-12-23. Move it on purpose, then run tools/emulator.py.
IMAGE = ("mcr.microsoft.com/azuredataexplorer/kustainer-linux"
         "@sha256:1eee73b27b3175c382b3ed6e37a44567242302020db12cbfa961f4131217238e")
NAME = "huntagent-kusto"      # + "-daily" / "-rollup": one container per job, so jobs never remove each other's
NETWORK = "huntagent-kusto-net"
MEMORY = "3g"                 # the emulator asks for at least 2 GB
DB = "NetDefaultDB"           # the emulator's built-in database
SCRATCH = "Planted"         # a second, volatile database for planted rows: the tables above stay empty
SERVER_TIMEOUT = "00:00:20"
QUERY_TIMEOUT_S = 30
_TOO_SLOW = f"the query did not finish in {QUERY_TIMEOUT_S} seconds"
_PREFIX = "Request is invalid and cannot be processed: "
# valid in Advanced Hunting, but they read from somewhere this container cannot reach
_OUTSIDE = re.compile(r"(?i)\b(?:externaldata|external_table|cluster)\s*\(|\bevaluate\s+\w+_request\b")


def _docker(*args):
    exe = shutil.which("docker")
    if not exe:
        return 127, "", "docker is not installed"
    try:
        p = subprocess.run([exe, *args], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as ex:
        return 1, "", f"{type(ex).__name__}: {ex}"
    return p.returncode, p.stdout, p.stderr


def _http(url, body, timeout):
    """POST JSON -> (status, parsed body). An error response from the engine is an
    answer, not an exception; a connection that fails raises OSError."""
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as ex:
        raw = ex.read().decode("utf-8", "replace")
        try:
            return ex.code, json.loads(raw)
        except ValueError:
            return ex.code, {"error": {"message": raw[:300]}}


def available():
    """True when Docker is here and the pinned emulator image has been pulled."""
    return _docker("image", "inspect", IMAGE)[0] == 0


def create_tables(columns):
    """The schema as one management command: every table, typed, with no rows."""
    return ".create tables " + ", ".join(
        f"{table} (" + ", ".join(f"['{c}']: {kind if kind in schema.KUSTO_TYPES else 'dynamic'}"
                                 for c, kind in cols.items()) + ")"
        for table, cols in columns.items())


class Engine:
    def __init__(self, docker=None, http=None, sleep=time.sleep, name=NAME, ready_tries=120):
        self._docker, self._http, self._sleep = docker or _docker, http or _http, sleep
        self.name, self._ready_tries = name, ready_tries
        self._url = None
        self._up = False             # a container of ours may exist
        self._pending = None         # the schema to start with, once a query needs running
        self._seen = {}
        self._columns = None
        self.version = None
        self.broken = None

    def _fail(self, why):
        self.broken = str(why).strip()[:300]
        log.warning("Kusto engine not used: %s", self.broken)
        self.stop()
        return False

    def _mgmt(self, csl, timeout=30, db=DB):
        return self._http(f"{self._url}/v1/rest/mgmt", {"db": db, "csl": csl}, timeout)

    def _query(self, kql, db=DB):
        body = {"db": db, "csl": kql, "properties": {"Options": {"servertimeout": SERVER_TIMEOUT}}}
        return self._http(f"{self._url}/v1/rest/query", body, QUERY_TIMEOUT_S)

    def _wake(self):
        """Start now if a start was put off until the first query."""
        if self._pending is not None:
            columns, self._pending = self._pending, None
            self.start(columns)

    def later(self, columns):
        """Start with this schema when the first query is run, and not before."""
        self._pending = columns

    def start(self, columns):
        """Start the container and create the tables. True when queries can be run."""
        if not schema.typed(columns):
            self.broken = "no typed schema on file"
            return False
        if self._docker("image", "inspect", IMAGE)[0] != 0:
            self.broken = f"emulator image not on this machine (docker pull {IMAGE})"
            log.warning("Kusto engine not used: %s", self.broken)
            return False
        self._docker("rm", "-f", self.name)                      # left behind by a killed run
        if self._docker("network", "inspect", NETWORK)[0] != 0:
            self._docker("network", "create", "--internal", NETWORK)
        self._up = True
        code, _, err = self._docker("run", "-d", "--rm", "--name", self.name, "--network", NETWORK, "-m", MEMORY,
                                    "-e", "ACCEPT_EULA=Y", IMAGE)
        if code != 0:
            return self._fail(f"docker run failed: {err}")
        code, address, err = self._docker(
            "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", self.name)
        if code != 0 or not address.strip():
            return self._fail(f"no container address: {err}")
        self._url = f"http://{address.strip()}:8080"
        for _ in range(self._ready_tries):
            try:
                status, body = self._mgmt(".show version", timeout=3)
                if status == 200:
                    self.version = body["Tables"][0]["Rows"][0][0]
                    break
            except (OSError, ValueError, KeyError, IndexError, TypeError):
                pass
            self._sleep(0.5)
        else:
            return self._fail("the engine did not answer in time")
        try:
            status, body = self._mgmt(create_tables(columns), timeout=60)
        except (OSError, ValueError) as ex:
            return self._fail(f"creating the tables failed: {ex}")
        if status != 200:
            return self._fail(f"creating the tables failed: {_reason(body)}")
        self._columns = columns
        return True

    def run(self, kql):
        """Execute one query -> {"error": None | the engine's reason, "columns": [names] | None},
        or None when there is no engine to ask or the query reads from outside."""
        if _OUTSIDE.search(kql):
            return None
        self._wake()
        if not self._url:
            return None
        if kql not in self._seen:
            try:
                status, out = self._query(kql)
            except TimeoutError:
                status, out = 408, {"error": {"message": _TOO_SLOW}}
            except (OSError, ValueError) as ex:
                self._fail(f"the engine stopped answering: {type(ex).__name__}: {ex}")
                return None
            if status == 200:
                try:
                    self._seen[kql] = {"error": None,
                                       "columns": [c["ColumnName"] for c in out["Tables"][0]["Columns"]]}
                except (KeyError, IndexError, TypeError):
                    self._seen[kql] = {"error": None, "columns": None}
            else:
                self._seen[kql] = {"error": _reason(out), "columns": None}
        return self._seen[kql]

    def run_on(self, kql, rows):
        """Execute one query against planted rows, {table: [{column: value}]}, and nothing else
        -> {"error": None | why there is no result, "matched": result rows | None}, or None when
        there is no engine to ask. The rows go into a scratch database made for this call and
        dropped after it, so the tables run() uses never hold a row. Not remembered: the answer
        depends on the rows."""
        if _OUTSIDE.search(kql):
            return None
        self._wake()
        if not self._url:
            return None
        drop = f".drop database {SCRATCH} ifexists"
        try:
            self._mgmt(drop)                                           # left behind by a killed run
            return self._planted(kql, rows)
        except (OSError, ValueError) as ex:
            self._fail(f"the engine stopped answering: {type(ex).__name__}: {ex}")
            return None
        finally:
            if self._url:
                try:
                    self._mgmt(drop)
                except (OSError, ValueError):
                    pass

    def _planted(self, kql, rows):
        for csl, db in ((f".create database {SCRATCH} volatile", DB), (create_tables(self._columns), SCRATCH)):
            status, out = self._mgmt(csl, 60, db)
            if status != 200:
                return {"error": f"could not prepare the test tables: {_reason(out)}", "matched": None}
        for table, batch in rows.items():
            if table not in self._columns or not batch:                # the name goes into a command: known tables only
                continue
            lines = "\n".join(json.dumps(row) for row in batch)
            status, out = self._mgmt(f'.ingest inline into table {table} with (format="multijson") <|\n{lines}', 60, SCRATCH)
            if status != 200:
                return {"error": f"could not load rows into {table}: {_reason(out)}", "matched": None}
        try:
            status, out = self._query(kql, SCRATCH)
        except TimeoutError:
            return {"error": _TOO_SLOW, "matched": None}
        if status != 200:
            return {"error": _reason(out), "matched": None}
        try:
            return {"error": None, "matched": len(out["Tables"][0]["Rows"])}
        except (KeyError, IndexError, TypeError):
            return {"error": "the engine's answer held no result table", "matched": None}

    def stop(self):
        if self._up:
            self._docker("rm", "-f", self.name)
        self._up, self._url, self._pending = False, None, None

    def status(self):
        """One line for the run log."""
        if self.broken:
            return f"not used ({self.broken})"
        return f"local Kusto engine {self.version}, empty tables" if self.version else "not started"


def _reason(body):
    """The engine's own explanation, as one line a reader can take in."""
    err = (body or {}).get("error") or {}
    text = " ".join(str(err.get("@message") or err.get("message") or body).split())
    if text.startswith(_PREFIX):
        text = text[len(_PREFIX):]
    return text if len(text) <= 400 else text[:397] + "..."


_active = None
_last = None


@contextmanager
def session(columns, job="run", engine=None):
    """Run a block with an engine behind run(). Nothing starts until the block
    has a query to run; the block runs whether or not the engine can start; the
    container is removed when the block ends, however it ends."""
    global _active, _last
    _active = _last = engine or Engine(name=f"{NAME}-{job}")
    _active.later(columns)
    try:
        yield _active
    finally:
        _active = None
        _last.stop()


def run(kql):
    return _active.run(kql) if _active else None


def run_on(kql, rows):
    return _active.run_on(kql, rows) if _active else None


def status():
    return _last.status() if _last else "not started"
