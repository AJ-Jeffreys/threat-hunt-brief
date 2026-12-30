"""Microsoft's own KQL parser, asked whether a starter query is valid.

Kusto.Language is the parser and binder behind Microsoft's query editors. It
resolves every name in a query against a declared schema, so it sees what a text
check cannot: a column that belongs to a different table, one dropped by an
earlier `project`, a type mismatch, a string that never closes. It ships as an
npm package, and kql/bind.js runs it under Node.

It answers "is this valid KQL for these tables", not "would this match
anything". Nothing here executes a query.

The parser is optional. Without Node, without the package, or without a typed
schema, every call answers None and the caller keeps its text lint.
"""

import hashlib
import json
import logging
import os
import shutil
import subprocess

from . import config, schema

log = logging.getLogger("huntagent.kqlparse")

DIR = config.ROOT / "kql"
PACKAGE = DIR / "node_modules" / "@kusto" / "language-service-next"
TIMEOUT_S = 60


class Unavailable(Exception):
    """The parser could not be run."""


def installed():
    return bool(shutil.which("node")) and PACKAGE.exists()


def _node(payload):
    """One Node process for the whole batch. The queries are model-written text
    and are only parsed; the process gets no environment beyond PATH."""
    node = shutil.which("node")
    if not node:
        raise Unavailable("node is not installed")
    if not PACKAGE.exists():
        raise Unavailable("the parser package is not installed (npm ci --prefix kql --ignore-scripts)")
    p = subprocess.run([node, str(DIR / "bind.js")], input=json.dumps(payload), capture_output=True, text=True,
                       timeout=TIMEOUT_S, cwd=DIR, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
    if p.returncode:
        raise Unavailable(f"bind.js exited {p.returncode}: {p.stderr.strip()[-200:]}")
    return json.loads(p.stdout)


class Parser:
    """Remembers every answer, so a query is parsed once per process, and stops
    asking after the first failure, so a broken install costs one attempt."""

    def __init__(self, run=None):
        self._run = run or _node
        self._seen = {}
        self.version = None
        self.broken = None

    def check_many(self, queries, columns):
        """-> one {"errors": [{code, message, line}], "columns": [names] | None} per
        query, or None when the parser cannot be used."""
        if self.broken or not schema.typed(columns):
            return None
        key = hashlib.sha1(json.dumps(columns, sort_keys=True).encode()).hexdigest()
        new = list(dict.fromkeys(q for q in queries if (key, q) not in self._seen))
        if new:
            try:
                out = self._run({"schema": columns, "queries": new})
                results = out["results"]
                if len(results) != len(new):
                    raise Unavailable(f"{len(results)} results for {len(new)} queries")
            except (Unavailable, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as ex:
                self.broken = f"{type(ex).__name__}: {ex}"[:300]
                log.warning("KQL parser unavailable, falling back to the text lint: %s", self.broken)
                return None
            self.version = out.get("version")
            self._seen.update({(key, q): r for q, r in zip(new, results)})
        return [self._seen[(key, q)] for q in queries]

    def check(self, kql, columns):
        out = self.check_many([kql], columns)
        return out[0] if out else None

    def status(self):
        """One line for the run log."""
        if self.broken:
            return f"text lint only ({self.broken})"
        return f"Microsoft KQL parser (Kusto.Language {self.version})" if self.version else "not used yet"


_default = Parser()
check, check_many, status = _default.check, _default.check_many, _default.status
