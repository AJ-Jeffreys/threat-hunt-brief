"""Are the values a query compares ActionType with real ones?

A parser cannot tell `ActionType == "ProcessCreated"` from `ActionType ==
"ProcessCreate"`: both are valid KQL, both run, and the second never matches
anything. The planted-row test cannot be trusted to tell either, since the
model that writes the rows can believe in the same wrong value. So the values
are compared with the list the Defender portal documents for each table
(config/action_types.json, tools/refresh_action_types.py).

Only tables with a published list are checked, and only exact comparisons: the
parser reports those, with the table each one was bound to (kql/bind.js).
"""

import difflib
from functools import lru_cache

from . import config

_FOLDS_CASE = {"=~", "!~", "in~", "!in~"}
SHOW_ALL = 6            # a list this short is shown whole; a longer one by its closest values


@lru_cache(maxsize=1)
def documented():
    """{table: [values]} from the reference file, read once."""
    return config.load_action_types()


def unknown(parsed, known):
    """What the parser found (kqlparse) against the documented values ->
    [{"value", "table", "line", "known"}], one per value, first use only."""
    out, seen = [], set()
    reads = (parsed or {}).get("tables") or []
    for use in (parsed or {}).get("literals") or []:
        if use.get("column") != "ActionType":
            continue
        tables = [use["table"]] if use.get("table") else reads
        tables = sorted(t for t in tables if (known or {}).get(t))
        if not tables:
            continue                      # no published list for what it reads: no opinion
        values = sorted({v for t in tables for v in known[t]})
        fold = use.get("op") in _FOLDS_CASE
        have = {v.lower() for v in values} if fold else set(values)
        for value in use.get("values") or []:
            key = (value, ", ".join(tables))
            if (value.lower() if fold else value) in have or key in seen:
                continue
            seen.add(key)
            out.append({"value": value, "table": key[1], "line": use.get("line"), "known": values})
    return out


def describe(miss):
    """One line for the reader and for the repair call. No line number: the same
    wrong value on another line is the same problem."""
    text = f'ActionType "{miss["value"]}" is not a documented value for {miss["table"]}'
    known = miss.get("known") or []
    if len(known) <= SHOW_ALL:
        return text + (f" (documented: {', '.join(known)})" if known else "")
    close = difflib.get_close_matches(miss["value"], known, n=3, cutoff=0.5)
    by_case = [k for k in known if k.lower() == miss["value"].lower()]
    close = by_case or close
    return text + (" (closest: " + ", ".join(f'"{c}"' for c in close) + ")" if close else "")
