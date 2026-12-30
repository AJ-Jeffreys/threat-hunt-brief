"""Grounding gate: nothing reaches the email that wasn't in the input.

An analyst pivots on IOCs from this email, so an invented IP or hash is worse
than none. Rules, applied per hypothesis:
  * structured `iocs` whose (refanged) value isn't in the bundle are dropped
  * high-precision IOC shapes in free text (IPv4, md5/sha1/sha256, CVE, URL)
    not in the bundle are redacted in place
  * `source_ids` must name bundle items; none valid -> hypothesis flagged uncited
  * `tables` must be real Advanced Hunting tables; unknown ones are moved to
    `unknown_tables` and flagged (shown, never silently trusted)
  * ATT&CK IDs must look like Txxxx(.xxx)

Domains are only checked in the structured `iocs` list: in prose, file names
like powershell.exe are indistinguishable from domains.
"""

import copy
import ipaddress
import re
from urllib.parse import urlsplit

from . import kqlparse, kusto, literals, logic

REDACTED = "⟨unverified IOC removed⟩"

_REFANG = [(re.compile(r"hxxp", re.I), "http"), (re.compile(r"\[\.\]|\(\.\)|\{\.\}"), "."),
           (re.compile(r"\[:\]"), ":"), (re.compile(r"\[at\]", re.I), "@")]

_FREE_TEXT_IOCS = [
    ("url", re.compile(r"\bh(?:xx|tt)ps?\[?:\]?//[^\s\"'<>)\]]+", re.I)),
    ("cve", re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)),
    ("sha256", re.compile(r"\b[a-f0-9]{64}\b", re.I)),
    ("sha1", re.compile(r"\b[a-f0-9]{40}\b", re.I)),
    ("md5", re.compile(r"\b[a-f0-9]{32}\b", re.I)),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\[\.\]|\.)){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
]
_ATTACK_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
TEXT_FIELDS = ("title", "hypothesis", "why_today", "look_for", "follow_up", "blind_spots", "false_positives",
               "next_steps")
# Addresses that can never be attacker infrastructure on the internet: loopback, RFC 1918,
# link-local (169.254.169.254 = cloud metadata), CGNAT, multicast/reserved. In a hunt they are
# the behavior itself ("python.exe reaching 169.254.169.254"), so the gate must leave them alone.
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3")]


def normalize(s):
    s = s or ""
    for pat, rep in _REFANG:
        s = pat.sub(rep, s)
    return s.lower()


def _grounded(value, haystack):
    """Whole-token match, not substring: an md5 inside a real sha256, an IP
    prefix (1.2.3.4 in 1.2.3.45) or a parent domain of a real subdomain must
    NOT count as grounded. A trailing '.', ':port' or '/path' is fine."""
    v = normalize(value).strip().rstrip("/.,;")
    if not v:
        return False
    pat = r"(?<![a-z0-9_\-.])" + re.escape(v) + r"(?![a-z0-9_\-]|\.[a-z0-9])"
    return re.search(pat, haystack) is not None


def _internal_ip(value):
    try:
        ip = ipaddress.ip_address(normalize(value))
    except ValueError:
        return False
    return any(ip in net for net in _INTERNAL_NETS)


def _internal_url(value):
    """A URL whose host is a non-routable address or localhost, e.g. the cloud
    metadata endpoint http://169.254.169.254/latest/meta-data. The host is parsed,
    so 169.254.169.254.evil.net and 127.0.0.1@evil.net do not qualify."""
    try:
        host = urlsplit(normalize(value)).hostname or ""
    except ValueError:
        return False
    return host == "localhost" or _internal_ip(host)


def _scrub(text, haystack, issues, replacement=REDACTED, where="text"):
    for kind, pat in _FREE_TEXT_IOCS:
        def repl(m, kind=kind):
            if (_grounded(m.group(0), haystack) or (kind == "ipv4" and _internal_ip(m.group(0)))
                    or (kind == "url" and _internal_url(m.group(0)))):
                return m.group(0)
            issues.append(f"redacted ungrounded {kind} in {where}: {m.group(0)}")
            return replacement
        text = pat.sub(repl, text)
    return text


# ---------------------------------------------------------------- starter KQL

KQL_REDACTED = "UNVERIFIED_IOC_REMOVED"   # identifier-safe: a quoted IOC stays a valid string literal
# Sentinel/Log Analytics tables an LLM reaches for that do NOT exist in Defender Advanced Hunting
_SENTINEL_TABLES = {"SigninLogs", "AuditLogs", "OfficeActivity", "SecurityEvent", "Syslog", "CommonSecurityLog",
                    "AzureActivity", "AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs",
                    "ThreatIntelligenceIndicator", "SecurityAlert", "SecurityIncident", "Event", "Heartbeat",
                    "MicrosoftGraphActivityLogs", "BehaviorAnalytics", "IdentityInfoBeta"}
# identifiers shaped like table names (a column such as ProcessVersionInfoCompanyName has no word
# boundary after "Info", so it doesn't match)
_TABLEISH = re.compile(r"\b[A-Z][A-Za-z]*(?:Events|Logs|Info|Beta|Evidence|Behaviors|Entities|Inventory|"
                       r"Vulnerabilities|Assessment|Nodes|Edges|Activity|Indicator)\b")
_LET = re.compile(r"\blet\s+([A-Za-z_]\w*)\s*=")
_AGO_DAYS = re.compile(r"\bago\(\s*(\d+)\s*d\s*\)")


def _strip_strings_and_comments(kql):
    r"""Returns (code_without_literals, unterminated_string: bool).
    KQL has two string forms. In a regular "..." literal a backslash escapes the
    next character. In a verbatim @"..." literal a backslash is just a backslash
    (@"\Users\" is complete) and the only escape is a doubled quote."""
    out, i, n, quote, verbatim = [], 0, len(kql), None, False
    while i < n:
        c = kql[i]
        if quote:
            if c == "\\" and not verbatim:
                i += 2
                continue
            if c == quote:
                if verbatim and kql.startswith(quote * 2, i):
                    i += 2
                    continue
                quote = None
                out.append(" ")
            i += 1
            continue
        if c in ("'", '"'):
            quote, verbatim = c, i > 0 and kql[i - 1] == "@"
            if verbatim:
                out.pop()        # the @ prefix belongs to the literal
        elif kql.startswith("//", i):
            j = kql.find("\n", i)
            i = n if j < 0 else j
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out), quote is not None


_ALIAS = re.compile(r"\b([A-Za-z_]\w*)\s*=(?![=~])")
_IDENT = re.compile(r"(?<![.\w$])([A-Z][A-Za-z0-9_]*)\b")   # .Field on dynamics is not a column


def _unknown_columns(code, all_tables, columns, lets):
    """CamelCase identifiers that are neither documented columns of the
    tables this query reads, nor names the query itself defines. Skipped
    entirely if any referenced table has no schema on file: no guessing."""
    if not columns:
        return []
    referenced = [t for t in all_tables if re.search(rf"\b{t}\b", code)]
    if not referenced or any(t not in columns for t in referenced):
        return []
    known = {c for t in referenced for c in columns[t]}
    defined = lets | set(_ALIAS.findall(code))
    out = []
    for ident in dict.fromkeys(_IDENT.findall(code)):
        if ident in known or ident in defined or ident in all_tables or ident in _SENTINEL_TABLES:
            continue
        if ident[-1].isdigit() and ident.rstrip("0123456789") in known | defined:   # join suffix: AccountUpn1
            continue
        out.append(ident)
    return out


# Tables Microsoft has deprecated, and what replaced each. Learn marks both Beta sign-in tables
# "(deprecated)": replaced on 2026-10-19, with existing queries "migrated automatically" (checked
# 2026-12-28; it does not say an old name fails). They are left out of config/defender_tables.json and
# config/defender_columns.json, so a query that reads one is rejected as an unknown table, and this
# lets the warning say what to use instead of leaving the reader, and the repair call, to guess.
DEPRECATED_TABLES = {"AADSignInEventsBeta": "EntraIdSignInEvents", "AADSpnSignInEventsBeta": "EntraIdSpnSignInEvents"}


def _deprecated(code):
    return [f"{old} is deprecated (Microsoft replaced it on 2026-10-19): use {new}, and check each column against it"
            for old, new in DEPRECATED_TABLES.items() if re.search(rf"\b{old}\b", code)]


def _advice(code):
    """Things worth saying about a valid query. The parser has no opinion on these."""
    w = []
    if re.search(r"(?i)\bsearch\s+(\*|in\b)", code):
        w.append("uses search * (slow and unscoped in Advanced Hunting)")
    if any(int(d) > 30 for d in _AGO_DAYS.findall(code)):
        w.append("lookback over 30 days (Advanced Hunting keeps 30 days)")
    return w


def _lint(kql, all_tables, columns):
    """The text lint -> (general problems, names that are not Defender tables, unknown column names)."""
    w = []
    code, open_string = _strip_strings_and_comments(kql)
    if open_string:
        w.append("unbalanced quotes")
    for o, c in ("()", "[]", "{}"):
        if code.count(o) != code.count(c):
            w.append(f"unbalanced {o}{c}")
    w += _advice(code)
    lets = set(_LET.findall(code))
    defined = lets | set(_ALIAS.findall(code))     # RmmEvidence = strcat(...) is a column, not a table
    bad = sorted({t for t in _TABLEISH.findall(code) if t not in all_tables and t not in defined}
                 | {t for t in re.findall(r"\b[A-Z]\w+\b", code) if t in _SENTINEL_TABLES and t not in lets})
    return w, bad, _unknown_columns(code, all_tables, columns, lets)


MAX_SHOWN = 6      # parser errors listed under a query; one broken string can raise several


def _reads(code, all_tables):
    """The tables a query's text names, with strings and comments already set aside."""
    return sorted(t for t in all_tables if re.search(rf"\b{t}\b", code))


def inspect(kql, all_tables, columns=None):
    """Check one starter query -> {"check", "rejected", "warnings", "problems", "logic_check", "reads"}.

    `check` is the furthest stage the query reached:
      "parser"  Microsoft's KQL parser bound it against the typed schema in
                `columns` (huntagent/kqlparse.py); its errors are reported as
                it words them. Nothing was executed.
      "engine"  the parser accepted it (or was not there) and a local Kusto
                engine executed it against empty tables (huntagent/kusto.py,
                only while a run has one up).
      "text"    neither was available: the text lint below guessed from the
                query's text, as it always did.
    `rejected` is True when the parser or the engine returned an error. Advice
    such as a long lookback, and an ActionType value the portal does not
    document for its table (huntagent/literals.py, parser path only), are
    warnings on a query that is otherwise valid.

    `warnings` are lines for the reader about whether the query is valid.
    `logic_check` are lines about whether a valid query does what a hunt needs
    (huntagent/logic.py: an exclusion by name alone, a threshold counted in
    fixed bins, a hash looked for in one place); they are read off the parser's
    tree, so there are none without it or on a query it rejected. `problems`
    has one entry per flagged thing of either kind and no line numbers, so two
    versions of a query can be compared. `reads` are the tables the query reads."""
    if not (kql or "").strip():
        return {"check": "text", "rejected": False, "warnings": ["no query was produced"],
                "problems": {"no query was produced"}, "logic_check": [], "reads": []}
    parsed = kqlparse.check(kql, columns)
    errors = parsed["errors"] if parsed else []
    ran = None if errors else kusto.run(kql)
    if parsed is None and ran is None:
        w, bad, unknown = _lint(kql, all_tables, columns)
        old = _deprecated(_strip_strings_and_comments(kql)[0])
        bad = [t for t in bad if t not in DEPRECATED_TABLES]         # they get a line of their own
        found = set(w) | {f"not a Defender table: {t}" for t in bad} | {f"unknown column {c}" for c in unknown} | set(old)
        w += old
        if bad:
            w.append(f"not Defender Advanced Hunting tables: {', '.join(bad)} (Sentinel/Log Analytics names?)")
        if unknown:
            w.append(f"column(s) not in the Microsoft Learn schema for the tables used: {', '.join(unknown[:8])} "
                     "(verify before running)")
        return {"check": "text", "rejected": False, "warnings": w, "problems": found, "logic_check": [],
                "reads": _reads(_strip_strings_and_comments(kql)[0], all_tables)}
    code = _strip_strings_and_comments(kql)[0]
    advice = _advice(code)
    values = literals.unknown(parsed, literals.documented())
    unsound = [] if errors else logic.query_findings(parsed)
    old = _deprecated(code)
    noted = old + [f"line {m['line']}: {literals.describe(m)}" for m in values] + advice
    also = {literals.describe(m) for m in values} | set(advice) | {f["text"] for f in unsound} | set(old)
    rest = {"logic_check": [(f"line {f['line']}: " if f.get("line") else "") + f["text"] for f in unsound],
            "reads": sorted(parsed.get("tables") or []) if parsed else _reads(code, all_tables)}
    if ran is not None:
        refused = [ran["error"]] if ran["error"] else []
        return dict(rest, check="engine", rejected=bool(refused), warnings=refused + noted,
                    problems=set(refused) | also)
    shown = [f"line {x['line']}: {x['message']}" for x in errors[:MAX_SHOWN]]
    if len(errors) > MAX_SHOWN:
        shown.append(f"and {len(errors) - MAX_SHOWN} more errors")
    return dict(rest, check="parser", rejected=bool(errors), warnings=shown + noted,
                problems={x["message"] for x in errors} | also)


def ran(sq):
    """True when a checked query (or a verdict from inspect) executed on the engine without error."""
    return sq.get("check") == "engine" and not sq.get("rejected")


def lint_kql(kql, all_tables, columns=None):
    """The reader's warnings for one query. `columns` is the schema from
    config/defender_columns.json: {table: {column: type}}."""
    return inspect(kql, all_tables, columns)["warnings"]


def problems(kql, all_tables, columns=None):
    """What the check flags, one entry per flagged thing. A warning line can name
    several columns, so two versions of a query are compared with this and not by
    counting warning lines."""
    return inspect(kql, all_tables, columns)["problems"]


def check_query(sq, haystack, issues, all_tables, columns=None):
    """Scrub ungrounded IOCs out of a starter query and check it. Returns a copy with
    `warnings`, `check` (the stage it reached) and `rejected`, as inspect() defines them."""
    sq = dict(sq)
    for f in ("why_this_query", "logic", "tuning"):
        v = sq.get(f)
        if isinstance(v, str):
            sq[f] = _scrub(v, haystack, issues)
        elif isinstance(v, list):
            sq[f] = [_scrub(x, haystack, issues) if isinstance(x, str) else x for x in v]
    sq["kql"] = _scrub(sq.get("kql") or "", haystack, issues, KQL_REDACTED, where="query")
    verdict = inspect(sq["kql"], all_tables, columns)
    sq["warnings"], sq["check"], sq["rejected"] = verdict["warnings"], verdict["check"], verdict["rejected"]
    sq["logic_check"], sq["reads"] = verdict["logic_check"], verdict["reads"]
    return sq


def flagged(sq):
    """True when the check has anything to say about a query: about its validity or about its logic."""
    return bool((sq or {}).get("warnings") or (sq or {}).get("logic_check"))


def card_findings(h, all_tables, columns=None):
    """Where a hunt's card promises what its query does not do (logic.card_findings), from the
    parser's tree when there is one and from the query's text when not."""
    kql = (h.get("starter_query") or {}).get("kql") or ""
    if not kql.strip():
        return []
    return logic.card_findings(h, kqlparse.check(kql, columns), all_tables, literals.documented(), kql=kql)


def settle_card(h, all_tables, columns=None):
    """Make the card say what the query does, in place, as the last word before a hunt is sent.
    `look_for` is the list of things the starter query checks, so a step there that names a
    table the query never reads, or an event type it never compares, moves to `follow_up`: the
    analyst still gets the step, labelled as theirs to run. A hypothesis sentence that names a
    table the query never reads cannot be moved anywhere, so it becomes a note on the card
    (`card_notes`). Returns one log line per step moved."""
    found = card_findings(h, all_tables, columns)
    steps = list(h.get("look_for") or [])
    moved = sorted({f["step"] for f in found if f["kind"] == "card-step" and 0 < f.get("step", 0) <= len(steps)})
    if moved:
        h["follow_up"] = [steps[n - 1] for n in moved] + list(h.get("follow_up") or [])
        h["look_for"] = [s for n, s in enumerate(steps, 1) if n not in moved]
    h["card_notes"] = [f["text"] for f in found if f["kind"] == "card-hypothesis"]
    return [f["text"].split(": add it")[0] + ": moved to follow up" for f in found if f["kind"] == "card-step"]


def check_hypothesis(h, haystack, registry, all_tables, columns=None):
    """Returns (cleaned_copy, issues). `haystack` must already be normalize()d."""
    h = copy.deepcopy(h)
    issues = []

    for f in TEXT_FIELDS:
        v = h.get(f)
        if isinstance(v, str):
            h[f] = _scrub(v, haystack, issues)
        elif isinstance(v, list):
            h[f] = [_scrub(x, haystack, issues) if isinstance(x, str) else x for x in v]

    kept = []
    for ioc in h.get("iocs") or []:
        if _grounded(ioc.get("value", ""), haystack):
            kept.append(ioc)
        else:
            issues.append(f"dropped ungrounded IOC {ioc.get('type')}: {ioc.get('value')}")
    h["iocs"] = kept

    ids = h.get("source_ids") or []
    good = [i for i in ids if i in registry]
    if len(good) != len(ids):
        issues.append(f"dropped unknown source ids: {sorted(set(ids) - set(good))}")
    h["source_ids"] = good
    h["uncited"] = not good
    # bundle ids mean nothing tomorrow: keep what they pointed at (the hunt library prints it)
    h["sources"] = [{"id": i, "label": registry[i].get("label", ""), "url": registry[i].get("url", "")} for i in good]

    tables = h.get("tables") or []
    h["tables"] = [t for t in tables if t in all_tables]
    h["unknown_tables"] = [t for t in tables if t not in all_tables]
    if h["unknown_tables"]:
        issues.append(f"tables not in the Advanced Hunting schema: {h['unknown_tables']}")

    h["attack"] = [a for a in h.get("attack") or [] if _ATTACK_ID.match(str(a.get("id", "")))]

    if isinstance(h.get("starter_query"), dict):
        h["starter_query"] = check_query(h["starter_query"], haystack, issues, all_tables, columns)
    return h, issues
