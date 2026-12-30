"""The Advanced Hunting schema as Microsoft Learn documents it: {table: {column: type}}.

tools/refresh_schema.py writes it to config/defender_columns.json. The prompt
shows it to the model, and the KQL parser binds every query against it.
"""

import re
from html import unescape

# Learn's wording -> the Kusto scalar type
TYPES = {"datetime": "datetime", "string": "string", "int": "int", "integer": "int", "long": "long",
         "bool": "bool", "boolean": "bool", "nullable bool": "bool", "dynamic": "dynamic", "object": "dynamic",
         "guid": "guid", "real": "real", "double": "real", "decimal": "decimal", "timespan": "timespan",
         "enum": "string"}
KUSTO_TYPES = frozenset(TYPES.values())


def _text(cell):
    return unescape(re.sub(r"<[^>]+>", "", cell)).replace("`", "").strip()


def parse_columns(page_html):
    """Column name -> type, from the first <table> on a table's reference page.
    Learn marks some names with a footnote asterisk ("AssignedRoles*"): the name
    is what comes before it. A type this file doesn't know becomes dynamic, the
    one type the parser accepts anywhere."""
    m = re.search(r"<table.*?</table>", page_html, re.S)
    if not m:
        return {}
    cols = {}
    for row in re.findall(r"<tr>(.*?)</tr>", m.group(0), re.S):
        cells = [_text(c) for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]
        name = re.match(r"[A-Za-z_]\w*", cells[0]) if cells else None
        if name:
            kind = cells[1].lower() if len(cells) > 1 else ""
            cols[name.group(0)] = TYPES.get(kind, "dynamic")
    return cols


def typed(columns):
    """True when the schema carries a type for every column (the parser needs them).
    A schema file from before 2026-12 is {table: [names]} and is not."""
    return bool(columns) and all(isinstance(c, dict) for c in columns.values())


def describe(columns, tables):
    """One line per table for a prompt: its columns, with the type of every one
    that is not a string."""
    lines = []
    for t in sorted(tables):
        cols = (columns or {}).get(t)
        if not cols:
            continue
        kinds = cols if isinstance(cols, dict) else {}
        lines.append(f"{t}: " + ", ".join(c if kinds.get(c, "string") == "string" else f"{c} ({kinds[c]})"
                                          for c in cols))
    return "\n".join(lines)


# --- documented ActionType values: {table: [value, ...]} (config/action_types.json)

_TABLE = re.compile(r"[A-Za-z_]\w*")


def parse_action_types(doc):
    """The published ActionType list -> {table: sorted unique values}. Reads the
    KQL Validator file ({"tables": [{"tableName", "actionTypes"}]}) and the
    XDR Internals export it is built from ([{"TableName", "ActionTypes"}]).
    Anything else gives {}: a table without a list is simply not checked."""
    entries = doc.get("tables") if isinstance(doc, dict) else doc
    out = {}
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        table = entry.get("tableName") or entry.get("TableName")
        values = entry.get("actionTypes") or entry.get("ActionTypes")
        if not (isinstance(table, str) and _TABLE.fullmatch(table) and isinstance(values, list)):
            continue
        kept = sorted({v.strip() for v in values if isinstance(v, str) and v.strip()})
        if kept:
            out[table] = kept
    return dict(sorted(out.items()))


def describe_action_types(documented, tables):
    """One line per table for a prompt: its documented ActionType values. Tables
    without a published list are left out."""
    return "\n".join(f"{t}: {', '.join(documented[t])}" for t in sorted(tables) if (documented or {}).get(t))
