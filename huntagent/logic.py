"""Is a query's logic sound, as far as code can tell?

The parser says a query is valid KQL, the engine says it runs, and the planted
rows say it finds one textbook case. None of them says the hunt is right: a
query can exclude any program named chrome.exe, look for a DLL's hash among
created processes, or count "two signals within an hour" in clock hours that
split 10:58 from 11:02, and pass all three. On 2026-12-28 a hand review of one
hunt found 13 such faults, and a count over the 93 stored queries found the
mechanical ones in most of them.

This module holds the faults that can be read off the bound syntax tree
(kql/bind.js reports the facts under `logic`), so they are caught the same way
every day. What needs judgement (does the query cover the technique's known
variants, is the lookback right for this campaign) is the review call's job
(huntagent/review.py), which is shown these findings.

Two kinds of check:
  query_findings   the query alone
  card_findings    the card against the query: a "look for" step that names a
                   table the query never reads, or an event type it never
                   compares, promises something the query does not do

A finding is {"kind", "text", "line"}. `text` carries no line number, so two
versions of a query can be compared by it (repair.apply).
"""

import ipaddress
import re

NAMES_SHOWN = 3
_HASH_LENGTH = {"MD5": 32, "SHA1": 40, "SHA256": 64}
_HEX = re.compile(r"^[A-Fa-f0-9]+$")
_IP_COLUMN = re.compile(r"(?:IP|Ip|IPAddress|IpAddress|IPv4|IPv6)$")
_EXACT = {"==", "=~", "!=", "!~", "in", "in~", "!in", "!in~"}
_CASE_SENSITIVE = {"==", "!=", "in", "!in"}
_HOST = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}$", re.I)
PLACEHOLDER = "UNVERIFIED_IOC_REMOVED"      # what the IOC gate leaves in a query (grounding.KQL_REDACTED)
# Where the sensor records the name a device asked for, when RemoteUrl has none.
DNS_ACTIONS = {"DnsQueryResponse", "DnsConnectionInspected", "SslConnectionInspected", "HttpConnectionInspected"}
# A file with a known hash can be the image of a process, a module a process loads, or a file on disk.
_HASH_TABLES = ("DeviceProcessEvents", "DeviceFileEvents", "DeviceImageLoadEvents")


def _facts(parsed):
    return (parsed or {}).get("logic") or {}


def _is_file_name(column):
    return column.endswith("FileName") and "VersionInfo" not in column


def _hash_kind(column):
    for kind in _HASH_LENGTH:
        if column.endswith(kind):
            return kind
    return None


def _is_hash(value, kind=None):
    lengths = [_HASH_LENGTH[kind]] if kind else _HASH_LENGTH.values()
    return len(value) in lengths and bool(_HEX.match(value))


def _is_address(value):
    value = value.strip()
    if not value or value == PLACEHOLDER:
        return True
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _some(values, n=NAMES_SHOWN):
    values = list(values)
    return ", ".join(values[:n]) + (f" and {len(values) - n} more" if len(values) > n else "")


def _name_only_exclusions(comparisons):
    for c in comparisons:
        if c.get("negated") and not c.get("anchored") and _is_file_name(c["column"]):
            yield {"kind": "name-only-exclusion", "line": c.get("line"), "text": (
                f"excludes by file name alone ({c['column']} {c['op']} {_some(c['values'])}): a program that carries "
                "one of these names is skipped wherever it runs from, so tie each name to its folder or signer")}


def _never_matches(comparisons):
    for c in comparisons:
        column, values = c["column"], [v for v in c["values"] if v != PLACEHOLDER]
        kind = _hash_kind(column)
        if kind and values:
            hashes = [v for v in values if _is_hash(v)]
            right = [v for v in hashes if _is_hash(v, kind)]
            if hashes and not right:
                yield {"kind": "never-matches", "line": c.get("line"), "text": (
                    f"{column} is compared with hashes of another length, so it can never match: compare each "
                    "kind of hash with its own column")}
            elif c["op"] in _CASE_SENSITIVE and any(v != v.lower() for v in right):
                yield {"kind": "never-matches", "line": c.get("line"), "text": (
                    f"{column} is compared case sensitively with a hash written in upper case, and Defender records "
                    "hashes in lower case: write the values in lower case or compare with in~")}
        elif _IP_COLUMN.search(column) and c["op"] in _EXACT:
            bad = [v for v in values if not _is_address(v)]
            if bad and len(bad) == len(values):      # a mixed list compared with both columns is fine
                yield {"kind": "never-matches", "line": c.get("line"), "text": (
                    f"{column} is compared with values that are not IP addresses ({_some(bad)}), which can never "
                    "match: compare host names with the column that holds host names")}


def _hash_pivot(comparisons, tables):
    """A list of file hashes looked for on devices should be looked for as a process image, as the
    process that did something, as a loaded module and as a file on disk."""
    uses = [c for c in comparisons if _hash_kind(c["column"]) and not c.get("negated")
            and any(_is_hash(v) for v in c["values"])]
    on_devices = [c for c in uses if c["table"] is None or c["table"].startswith("Device")]
    if not on_devices:
        return
    kind = _hash_kind(on_devices[0]["column"])
    initiating = f"InitiatingProcess{kind}"
    read = {t for c in on_devices for t in ([c["table"]] if c["table"] else [t for t in tables if t in _HASH_TABLES])}
    missing = ([] if any(c["column"].startswith("InitiatingProcess") for c in on_devices) else [initiating])
    missing += [t for t in _HASH_TABLES if t not in read]
    if not missing:
        return
    places = sorted({f"{c['table']}.{c['column']}" if c["table"] else c["column"] for c in on_devices})
    yield {"kind": "hash-pivot", "line": on_devices[0].get("line"), "text": (
        f"hash indicators are looked for only in {', '.join(places)}: a DLL is loaded and a dropped file is written, "
        f"and neither is a created process, so also check {', '.join(missing)}")}


def _host_pivot(comparisons, parsed):
    uses = [c for c in comparisons if c["column"] == "RemoteUrl" and not c.get("negated")
            and any(_HOST.match(v) for v in c["values"])]
    if not uses:
        return
    compared = {v for c in list(comparisons) + list((parsed or {}).get("literals") or [])
                if c["column"] == "ActionType" for v in c["values"]}
    if compared & DNS_ACTIONS:
        return
    hosts = [v for c in uses for v in c["values"] if _HOST.match(v)]
    yield {"kind": "host-pivot", "line": uses[0].get("line"), "text": (
        f"host names ({_some(dict.fromkeys(hosts))}) are matched only against RemoteUrl, which is not always filled: "
        "also match the name the device asked DNS for (DeviceEvents, ActionType DnsQueryResponse, in AdditionalFields)")}


def _fixed_bins(binned):
    for b in binned:
        names = [n for n, limit in zip(b.get("names") or [], b.get("limits") or []) if limit and limit >= 1]
        if names:
            yield {"kind": "fixed-bins", "line": b.get("line"), "text": (
                f"{' and '.join(names)} is counted in fixed {b.get('span')} bins and then compared with a threshold: "
                "activity that straddles a bin edge is split in two and can fall under it, so correlate with a join "
                "and a time difference, or count over overlapping windows")}


# `has` matches whole terms, so a stem is a predicate that is silently never true. Only needles that
# are certain to be stems of what Defender writes are listed: anything wider would cry wolf.
_STEMS = {
    "controlset": "Defender writes the key as ControlSet001, one term",
    "currentcontrolset": "Defender writes the key as ControlSet001, not CurrentControlSet",
    "http": "https is a different term, so every https URL is missed",
    "-enc": "-EncodedCommand, -e and -ec are different terms",
}
_HAS = {"has", "has_cs", "has_any", "has_all", "!has", "!has_cs"}
_SUFFIX = {"endswith", "endswith_cs", "!endswith", "!endswith_cs", "hassuffix", "!hassuffix"}
_FILE_ENDINGS = {"exe", "dll", "sys", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk",
                 "msi", "msix", "scr", "cpl", "zip", "rar", "7z", "iso", "img", "vhd", "tmp", "dat", "db", "log", "txt",
                 "json", "xml", "yaml", "yml", "ini", "config", "py", "pyc", "sh", "php", "aspx", "ashx", "jsp", "pdf",
                 "doc", "docx", "docm", "xls", "xlsx", "xlsm", "one", "svg", "html", "htm", "url", "key", "pem"}


def _whole_terms(comparisons):
    for c in comparisons:
        if c["op"] in _HAS:
            for v in c["values"]:
                why = _STEMS.get(str(v).lower())
                if why:
                    yield {"kind": "whole-term", "line": c.get("line"), "text": (
                        f'{c["column"]} {c["op"]} "{v}" matches whole terms only and {why}: use contains, hasprefix '
                        "or a regular expression")}


def _placeholders(comparisons):
    for c in comparisons:
        if c["values"] and all(v == PLACEHOLDER for v in c["values"]):
            always = c["op"].startswith("!") != bool(c.get("negated"))
            yield {"kind": "placeholder", "line": c.get("line"), "text": (
                f"{c['column']} {c['op']} is compared with a list that holds only a removed indicator, so it is "
                + ("true for every row" if always else "never true")
                + ": empty the list and guard it with array_length(list) > 0, or drop the stage")}


def _loose_suffixes(comparisons):
    for c in comparisons:
        if c["op"] not in _SUFFIX:
            continue
        loose = [v for v in c["values"] if _HOST.match(str(v)) and str(v).rsplit(".", 1)[-1].lower() not in _FILE_ENDINGS]
        if loose:
            yield {"kind": "loose-suffix", "line": c.get("line"), "text": (
                f'{c["column"]} {c["op"]} "{loose[0]}" also matches evil-{loose[0]}: compare with the exact name or '
                f'with ".{loose[0]}"')}


def _file_actions(parsed):
    tables = (parsed or {}).get("tables") or []
    for c in (parsed or {}).get("literals") or []:
        on_files = c.get("table") == "DeviceFileEvents" or (c.get("table") is None and tables == ["DeviceFileEvents"])
        if (on_files and c.get("column") == "ActionType" and c.get("op") in ("==", "=~", "in", "in~")
                and [str(v).lower() for v in c.get("values") or []] == ["filecreated"]):
            yield {"kind": "file-action", "line": c.get("line"), "text": (
                "the file stage keeps only FileCreated: a download or a dropper often writes a temporary name and "
                "renames it, so also keep FileRenamed (and FileModified where an existing file is overwritten)")}


def query_findings(parsed):
    """What the bound tree shows is wrong with a query's logic -> [{"kind", "text", "line"}], each
    distinct text once. `parsed` is the parser's answer for the query (kqlparse.check); an answer
    without the `logic` facts, or none at all, raises nothing."""
    facts = _facts(parsed)
    comparisons = facts.get("comparisons") or []
    found = [*_never_matches(comparisons), *_name_only_exclusions(comparisons),
             *_hash_pivot(comparisons, (parsed or {}).get("tables") or []), *_host_pivot(comparisons, parsed),
             *_fixed_bins(facts.get("binned") or []), *_whole_terms(comparisons), *_placeholders(comparisons),
             *_loose_suffixes(comparisons), *_file_actions(parsed)]
    out, seen = [], set()
    for f in found:
        if f["text"] not in seen:
            seen.add(f["text"])
            out.append(f)
    return out


# ---------------------------------------------------------------- the card against the query

def _named(names, text):
    return [n for n in sorted(names) if re.search(rf"(?<![A-Za-z0-9_]){re.escape(n)}(?![A-Za-z0-9_])", text or "")]


def _reads_and_compares(parsed, kql, all_tables, action_types):
    """(tables the query reads, ActionType values it compares, lower case). From the bound tree
    when there is one, else from the query's text with strings and comments set aside."""
    if parsed:
        compared = {v.lower() for c in list(_facts(parsed).get("comparisons") or []) + list(parsed.get("literals") or [])
                    if c["column"] == "ActionType" for v in c["values"]}
        return set(parsed.get("tables") or []), compared
    from . import grounding                      # grounding imports this module
    code = grounding._strip_strings_and_comments(kql or "")[0]
    known = {v for values in (action_types or {}).values() for v in values}
    quoted = {m.lower() for m in re.findall(r"[\"']([^\"'\n]+)[\"']", kql or "")}
    return set(_named(all_tables, code)), {v.lower() for v in known} & quoted


def card_findings(hunt, parsed, all_tables, action_types, kql=None):
    """Where the card promises what the query does not do -> [{"kind", "text", "line"}].

    `look_for` is what the starter query checks (pivots the analyst runs by hand belong in
    `follow_up`, which is not compared), so a step there that names a table the query never
    reads, or a documented ActionType value the query never compares, is a disagreement. So
    is a hypothesis sentence that names a table the query never reads."""
    if not parsed and not (kql or "").strip():
        return []
    reads, compared = _reads_and_compares(parsed, kql, all_tables, action_types)
    out = []
    for n, step in enumerate(hunt.get("look_for") or [], 1):
        if not isinstance(step, str):
            continue
        tables = _named(all_tables, step)
        unread = [t for t in tables if t not in reads]
        if unread:
            out.append({"kind": "card-step", "line": None, "step": n, "text": (
                f"step {n} of 'look for' names {', '.join(unread)}, which the query never reads: add it to the query "
                "or move the step to the follow up list")})
            continue
        events = [v for t in tables for v in _named((action_types or {}).get(t) or [], step)]
        unused = [v for v in dict.fromkeys(events) if v.lower() not in compared]
        if unused:
            out.append({"kind": "card-step", "line": None, "step": n, "text": (
                f"step {n} of 'look for' names ActionType {', '.join(unused)}, which the query never compares: add it "
                "to the query or move the step to the follow up list")})
    unread = [t for t in _named(all_tables, hunt.get("hypothesis")) if t not in reads]
    if unread:
        out.append({"kind": "card-hypothesis", "line": None, "text": (
            f"the hypothesis names {', '.join(unread)}, which the query never reads")})
    return out
