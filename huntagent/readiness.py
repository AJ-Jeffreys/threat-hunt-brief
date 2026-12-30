"""Is a nominated query fit to be a Defender XDR custom detection rule?

The Friday nomination is pasted into Defender's custom detection wizard by
hand. Microsoft documents what a rule's query should return and how each
schedule bounds it, and those rules are mechanical, so they are checked here
from what the KQL parser reports about the query (kql/bind.js: the columns it
returns, the tables it reads, its operators and its `ago()` bounds on the
event time). No model is asked, and nothing is run.

Source for every rule below: "Create custom detection rules",
https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules (page
dated 2026-12-17, read 2026-12-23). Where Microsoft says "recommend", a miss is
still reported as a failure: an alert without ReportId or an entity is one the
analyst would have to fix in the wizard anyway.

What it cannot see: volume. Each run raises at most 150 alerts, and only the
tenant can say whether a query stays under that.
"""

import re

from . import grounding

HOUR, DAY = 3600, 86400
# key -> the wizard's label, how to say it, the period, and how far back a run sees (Defender data)
FREQUENCIES = {
    "24h": {"label": "Every 24 hours", "every": "every 24 hours", "period": 24 * HOUR, "sees": 30 * DAY,
            "sees_text": "30 days"},
    "12h": {"label": "Every 12 hours", "every": "every 12 hours", "period": 12 * HOUR, "sees": 48 * HOUR,
            "sees_text": "48 hours"},
    "3h": {"label": "Every 3 hours", "every": "every 3 hours", "period": 3 * HOUR, "sees": 12 * HOUR,
           "sees_text": "12 hours"},
    "1h": {"label": "Every hour", "every": "every hour", "period": HOUR, "sees": 4 * HOUR, "sees_text": "4 hours"},
    "continuous": {"label": "Continuous (NRT)", "every": "continuously", "period": None, "sees": None,
                   "sees_text": None},
}
SEVERITIES = ("informational", "low", "medium", "high")
# ATT&CK v19 (2026-04) split Defense Evasion into Stealth and Defense Impairment
TACTICS = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
           "Privilege Escalation", "Stealth", "Defense Impairment", "Credential Access", "Discovery",
           "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"]
_V19 = {"Stealth", "Defense Impairment"}
# columns the wizard maps to an impacted asset by itself, by entity type
ASSETS = {
    "Device": ["DeviceId", "DeviceName", "RemoteDeviceName"],
    "Mailbox": ["RecipientEmailAddress", "SenderFromAddress", "SenderMailFromAddress", "SenderObjectId",
                "RecipientObjectId"],
    "User": ["AccountObjectId", "AccountSid", "AccountUpn", "InitiatingProcessAccountSid",
             "InitiatingProcessAccountUpn"],
}
# Continuous (near real time): one table from this list, and only these operators
NRT_TABLES = {"AlertEvidence", "CloudAppEvents", "DeviceEvents", "DeviceFileCertificateInfo", "DeviceFileEvents",
              "DeviceImageLoadEvents", "DeviceLogonEvents", "DeviceNetworkEvents", "DeviceNetworkInfo", "DeviceInfo",
              "DeviceProcessEvents", "DeviceRegistryEvents", "EmailAttachmentInfo", "EmailEvents",
              "EmailPostDeliveryEvents", "EmailUrlInfo", "IdentityDirectoryEvents", "IdentityLogonEvents",
              "IdentityQueryEvents", "UrlClickEvents"}
NRT_OPERATORS = {"where", "extend", "project", "project-away", "project-rename", "parse", "parse-kv", "print",
                 "datatable"}
MAX_REFS = 3            # {{Column}} references the wizard allows in an alert title or description
ALERT_CAP = 150         # alerts one run can raise
_REF = re.compile(r"\{\{\s*([A-Za-z_]\w*)\s*\}\}")
_INDICATORS = ("url", "sha256", "sha1", "md5", "ipv4")
_PREFIX = "rule readiness: "


def _span(seconds):
    for size, word in ((DAY, "day"), (HOUR, "hour"), (60, "minute")):
        if seconds % size == 0:
            n = seconds // size
            return f"{n} {word}{'' if n == 1 else 's'}"
    return f"{seconds} seconds"


def indicators(kql):
    """Indicator values written into a query: URLs, hashes and routable addresses. An internal
    address (loopback, cloud metadata) is behavior, not an indicator."""
    found = []
    for kind, pattern in grounding._FREE_TEXT_IOCS:
        if kind not in _INDICATORS:
            continue
        for m in pattern.finditer(kql or ""):
            value = m.group(0)
            if (kind == "ipv4" and grounding._internal_ip(value)) or (kind == "url" and grounding._internal_url(value)):
                continue
            if value not in found:
                found.append(value)
    return found


def continuous(parsed):
    """-> {"eligible", "why"}: may this query run as a Continuous (NRT) rule, and if not, why not."""
    tables, why = parsed.get("tables") or [], []
    if len(tables) != 1:
        why.append(f"reads {len(tables)} tables")
    else:
        why += [f"{t} is not on Microsoft's list of tables for Continuous rules" for t in tables if t not in NRT_TABLES]
    extra = [op for op in parsed.get("operators") or [] if op not in NRT_OPERATORS]
    if extra:
        why.append("uses " + ", ".join(extra))
    return {"eligible": not why, "why": why}


def _frequency(rule, parsed, nrt):
    key = rule.get("frequency")
    f = FREQUENCIES.get(key)
    if not f:
        return None, {"ok": False, "fix": False, "text": f"no usable frequency was proposed ({key!r})"}
    if key == "continuous":
        if nrt["eligible"]:
            return None, {"ok": True, "fix": False, "text": "qualifies for Continuous (NRT): one supported table, "
                                                            "no join, union or summarize"}
        return None, {"ok": False, "fix": False,
                      "text": "was proposed as Continuous (NRT) but does not qualify: " + "; ".join(nrt["why"])}
    windows = parsed.get("windows") or []
    sized = [w["seconds"] for w in windows if w.get("seconds")]
    rule_runs = f"a rule that runs {f['every']}"
    if not windows:
        return None, {"ok": True, "fix": True,
                      "text": f"has no Timestamp filter: each run covers the {f['sees_text']} {rule_runs} sees"}
    if not sized:
        return None, {"ok": None, "fix": False, "text": "has a Timestamp filter the check could not size: make sure "
                                                        f"it fits the {f['sees_text']} {rule_runs} sees"}
    window = max(sized)
    if window > f["sees"]:
        text, ok = f"looks back {_span(window)}, but {rule_runs} only sees the last {f['sees_text']}", False
    elif window < f["period"]:
        text, ok = (f"only looks at the last {_span(window)} but would run {f['every']}: events in between "
                    "are never checked"), False
    else:
        text, ok = f"looks back {_span(window)}, inside the {f['sees_text']} {rule_runs} sees", True
    return window, {"ok": ok, "fix": True, "text": text}


def _alert_text(rule, columns):
    bad = []
    for label, field in (("alert title", "alert_title"), ("alert description", "alert_description")):
        refs = _REF.findall(str(rule.get(field) or ""))
        unknown = [r for r in dict.fromkeys(refs) if r not in columns]
        if unknown:
            bad.append(f"the {label} refers to " + ", ".join("{{" + r + "}}" for r in unknown)
                       + ", which the query does not return")
        if len(set(refs)) > MAX_REFS:
            bad.append(f"the {label} names {len(set(refs))} columns and the wizard allows {MAX_REFS}")
    return bad


def _unchecked(why):
    return {"checked": False, "why": why, "items": [], "ready": False, "assets": [], "continuous": None,
            "window": None}


def check(nom, parsed):
    """-> the verdict for one nomination, given what kqlparse.check says about its query:
    {"checked", "ready", "items": [{"key", "ok", "fix", "text"}], "assets", "continuous", "window"}.
    An item's `ok` is True, False, or None for a note; `fix` marks a failure that rewriting the
    query can clear. Without the parser, or for a query it rejects, nothing is claimed."""
    rule = nom.get("rule")
    if not isinstance(rule, dict):
        return _unchecked("the nomination has no rule settings")
    if parsed is None:
        return _unchecked("the query check had no parser to read the query's results with")
    if parsed.get("errors") or parsed.get("columns") is None:
        return _unchecked("the query does not parse, so what it returns is unknown")
    columns, tables = parsed["columns"], parsed.get("tables") or []
    items = []

    def add(key, ok, text, fix=True):
        items.append({"key": key, "ok": ok, "fix": fix, "text": text})

    for key, column in (("timestamp", "Timestamp"), ("reportid", "ReportId")):
        add(key, column in columns, f"returns {column}" if column in columns else f"does not return {column}")
    if any(t.startswith("Device") for t in tables):
        add("deviceid", "DeviceId" in columns, "returns DeviceId" if "DeviceId" in columns
            else "reads Defender for Endpoint tables but does not return DeviceId")
    assets = [{"type": kind, "columns": [c for c in names if c in columns]} for kind, names in ASSETS.items()]
    assets = [a for a in assets if a["columns"]]
    if assets:
        add("asset", True, "can map an impacted asset: "
            + "; ".join(f"{a['type']} ({', '.join(a['columns'])})" for a in assets))
    else:
        add("asset", False, "returns no column the wizard can map as an impacted asset (such as DeviceId, "
                            "AccountObjectId, AccountSid, AccountUpn or RecipientEmailAddress)")
    nrt = continuous(parsed)
    window, verdict = _frequency(rule, parsed, nrt)
    items.append(dict(verdict, key="frequency"))
    if rule.get("frequency") != "continuous":
        if parsed.get("windows"):
            add("timestamp_filter", None, "filters on Timestamp. Microsoft advises against that in a rule: each run "
                "is already limited by ingestion time, and the filter can drop events that arrive late", fix=False)
        add("continuous", None, "could also run as Continuous (NRT)" if nrt["eligible"]
            else "cannot run as Continuous (NRT): " + "; ".join(nrt["why"]), fix=False)
    if nom.get("severity") not in SEVERITIES:
        add("severity", False, f"severity {nom.get('severity')!r} is not one the wizard offers "
                               f"({', '.join(SEVERITIES)})", fix=False)
    found = indicators((nom.get("starter_query") or {}).get("kql"))
    add("indicators", not found, "contains no indicator values" if not found
        else "contains indicator values (" + ", ".join(found[:4]) + "): a rule has to outlive the campaign", fix=False)
    bad = _alert_text(rule, columns)
    if bad:
        add("alert_text", False, "; ".join(bad), fix=False)
    items = [{"key": i["key"], "ok": i["ok"], "fix": i["fix"], "text": i["text"]} for i in items]
    return {"checked": True, "ready": not any(i["ok"] is False for i in items), "items": items, "assets": assets,
            "continuous": nrt, "window": window}


def problems(nom, parsed):
    """The failures a rewrite of the query can clear, worded for the repair pass and comparable
    between two versions of a query."""
    return {_PREFIX + i["text"] for i in check(nom, parsed)["items"] if i["ok"] is False and i["fix"]}


def fields(nom, verdict):
    """The rule's settings in the order of Defender's custom detection wizard:
    [(step, [(field, value)])]. The query is step one of the wizard and is shown apart."""
    rule = nom.get("rule") or {}
    f = FREQUENCIES.get(rule.get("frequency"))
    names = {a.get("id"): a.get("name", "") for a in nom.get("attack") or []}
    chosen = [t for t in rule.get("techniques") or [] if t in names] or list(names)
    parents = list(dict.fromkeys(t.split(".")[0] for t in chosen))
    subs = [t for t in chosen if "." in t]
    tactic = str(rule.get("tactic") or "")
    actions = [str(a).strip() for a in rule.get("recommended_actions") or [] if str(a).strip()]
    alert = [
        ("Alert title", rule.get("alert_title") or ""),
        ("Severity", str(nom.get("severity") or "").capitalize()),
        ("Category", f"{tactic} (the closest entry in the list: Microsoft does not document its values)"),
        ("Tactic", tactic + (" (an ATT&CK v19 name: the wizard may still list it under Defense evasion)"
                             if tactic in _V19 else "")),
        ("Techniques", ", ".join(f"{t} {names.get(t, '')}".strip() for t in parents)),
        ("Sub-techniques", ", ".join(f"{t} {names.get(t, '')}".strip() for t in subs) or "none"),
        ("Description", rule.get("alert_description") or ""),
        ("Recommended actions", " ".join(f"{n}. {a}" for n, a in enumerate(actions, 1))),
    ]
    entities = [(a["type"], ", ".join(a["columns"])) for a in (verdict or {}).get("assets") or []]
    return [
        ("General", [("Detection name", nom.get("name") or ""),
                     ("Frequency", f["label"] if f else "(none proposed)")]),
        ("Alert settings", alert),
        ("Impacted entities", entities or [("", "none of the query's columns can be mapped: add one before saving")]),
        ("Automated actions", [("", "None. Leave every action off until the rule has run quietly for a while.")]),
        ("Scope", [("", "All devices, or the device groups your team scopes rules to.")]),
    ]


def verdict_line(verdict):
    """The readiness verdict in one plain line, for the text email, the draft file and the kit."""
    if not verdict:
        return ""
    if not verdict.get("checked"):
        return f"Readiness: not checked ({verdict.get('why')})"
    failed = [i["text"] for i in verdict["items"] if i["ok"] is False]
    if failed:
        return "Readiness: NOT rule-ready yet: " + "; ".join(failed)
    return "Readiness: meets what Microsoft documents for a custom detection rule"


def sheet_lines(nom):
    """The rule sheet as plain lines ([] for a nomination without rule settings)."""
    if not isinstance(nom.get("rule"), dict):
        return []
    verdict = nom.get("readiness")
    lines = ["Rule sheet, in the order of Defender's custom detection wizard", verdict_line(verdict)]
    for step, pairs in fields(nom, verdict):
        lines.append(step)
        lines += ["  " + (f"{field}: " if field else "") + " ".join(str(value).split()) for field, value in pairs]
    return [ln for ln in lines if ln]
