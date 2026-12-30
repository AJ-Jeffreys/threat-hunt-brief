"""Friday roll-up: what the last four weeks of hunts have in common, and the
one detection most worth building next.

The numbers (hunts per technique, distinct days, whether the Hunt Pack has a
detection for it) are counted here, not by the model. Claude groups the hunts
into themes and drafts the nominated detection by merging the source hunts'
queries; everything it cites is checked against the hunts it was given, and
the merged query goes through the same gate and lint as a daily starter query.
"""

import copy
import json
from collections import Counter
from datetime import timedelta

from . import grounding, kqlparse, library, llm, planted, readiness, repair, review, tracker

WINDOW_WEEKS = 4
_TEXT_FIELDS = ("name", "theme", "rationale", "false_positives", "blind_spots", "validation_steps")
_RULE_TEXT = ("alert_title", "alert_description", "recommended_actions")


def week_id(d):
    year, week, _ = d.isocalendar()
    return f"{year}-W{week:02d}"


def week_start(d):
    return d - timedelta(days=d.weekday())


def target_monday(today, this_week=False):
    """Monday of the week a run on `today` rolls up. Friday to Sunday it is the
    current week. Monday to Thursday it is the week before: the timer only fires
    then when the server was off on Friday, and that roll-up belongs to the week
    it missed (and must not use up the new week's slot)."""
    monday = week_start(today)
    return monday if this_week or today.weekday() >= 4 else monday - timedelta(days=7)


def window(monday):
    """(first, last) ISO dates of the roll-up window: the target week and the three before it."""
    return ((monday - timedelta(weeks=WINDOW_WEEKS - 1)).isoformat(), (monday + timedelta(days=6)).isoformat())


def label(hunts):
    """Copies of the hunts, oldest first, each with a citable id (H1, H2, ...)."""
    out = []
    for i, h in enumerate(sorted(hunts, key=lambda h: (h["run_date"], h.get("rank") or 0)), 1):
        out.append(dict(h, hid=f"H{i}"))
    return out


def _pack_covers(tid, pack_ids):
    """True if the Hunt Pack lists this technique, its parent, or one of its sub-techniques."""
    return any(p == tid or tid.startswith(p + ".") or p.startswith(tid + ".") for p in pack_ids)


def technique_stats(hunts, pack, top=12):
    pack_ids = {t for d in pack for t in d.get("techniques", [])}
    count, days, names = Counter(), {}, {}
    for h in hunts:
        for a in h.get("attack") or []:
            tid = a.get("id")
            if not tid:
                continue
            count[tid] += 1
            days.setdefault(tid, set()).add(h["run_date"])
            names.setdefault(tid, a.get("name", ""))
    rows = [{"id": t, "name": names[t], "hunts": count[t], "days": len(days[t]), "pack": _pack_covers(t, pack_ids)}
            for t in count]
    rows.sort(key=lambda r: (-r["days"], -r["hunts"], r["id"]))
    return rows[:top]


def stats(hunts, monday, pack):
    """`hunts` must already be label()ed."""
    return {
        "n_hunts": len(hunts),
        "n_days": len({h["run_date"] for h in hunts}),
        "first": min((h["run_date"] for h in hunts), default=""),
        "last": max((h["run_date"] for h in hunts), default=""),
        "this_week": [h for h in hunts if h["run_date"] >= monday.isoformat()],
        "lanes": dict(Counter(h.get("lane", "?") for h in hunts)),
        "techniques": technique_stats(hunts, pack),
    }


def _hunt_block(h):
    cov = h.get("coverage") or {}
    attack = ", ".join(f"{a.get('id')} {a.get('name', '')}".strip() for a in h.get("attack") or [])
    return "\n".join([
        f"[{h['hid']}] {h['run_date']} #{h.get('rank')} · {h.get('lane', '')} · {h.get('priority', '?')} priority"
        + (" · follow-up" if h.get("is_follow_up") else ""),
        f"Title: {h.get('title')}",
        f"Hypothesis: {h.get('hypothesis')}",
        f"ATT&CK: {attack or '-'}",
        f"Tables: {', '.join(h.get('tables') or []) or '-'}",
        f"Hunt Pack coverage: {cov.get('status', 'n/a')}. {cov.get('note', '')}",
        "Starter query:",
        library.query_of(h) or "(none)",
    ])


# what became of an earlier nomination's kit, as the model is told it (tracker.fates)
_FATE = {"built": "built", "dropped": "dropped by the analyst", "stale": "never built: it went stale", "open": "open"}


def build_prompt(today, hunts, monday, pack, past, focus_tables, other_tables, fates=None):
    """`hunts` must already be label()ed. `fates` is {week: state of that week's kit}."""
    s = stats(hunts, monday, pack)
    lanes = "\n".join(f"- {lane}: {', '.join(t)}" for lane, t in focus_tables.items())
    pack_lines = "\n".join(f"- #{d['id']} {d['name']} ({', '.join(d['techniques'])}; {d['tactic']})" for d in pack) \
        or "- (none on file)"
    fates = fates or {}
    nominated = "\n".join(f"- {p['week']}: {p['name']}"
                          + (f" ({_FATE[fates[p['week']]]})" if fates.get(p["week"]) in _FATE else "")
                          for p in past) or "- (none yet: this is the first roll-up)"
    recurrence = "\n".join(
        f"- {t['id']} {t['name']}: {t['hunts']} hunts on {t['days']} days; "
        f"Hunt Pack: {'has a detection for this technique' if t['pack'] else 'no detection'}" for t in s["techniques"])
    blocks = "\n\n".join(_hunt_block(h) for h in hunts)
    return f"""Today is {today}. Roll-up window: {s['first']} to {s['last']}, {s['n_hunts']} hunts from \
{s['n_days']} daily briefs. Hunts dated {monday.isoformat()} or later are from this week.

<defender_tables>
Analyst focus lanes and their Advanced Hunting tables:
{lanes}
Other valid tables: {', '.join(sorted(other_tables))}
</defender_tables>

<existing_detections>
The Hunt Pack today (Defender XDR, KQL):
{pack_lines}
</existing_detections>

<already_nominated>
Detections nominated in earlier roll-ups:
{nominated}
</already_nominated>

<technique_recurrence>
Counted from the hunts below (ATT&CK technique: hunts, distinct days):
{recurrence}
</technique_recurrence>

<hunts>
{blocks}
</hunts>

Produce this week's roll-up: `summary`, 3-6 `themes`, exactly one `nomination`, and up to three `runners_up`, \
following the system instructions."""


def _haystack(hunts):
    """What the model was shown of each hunt, and nothing else: an indicator in the
    roll-up must appear here to survive. The stored payload is not used, because it
    also holds the daily gate's notes, which spell out the very values it removed."""
    return grounding.normalize("\n\n".join(_hunt_block(h) for h in hunts))


def sources(hunt_ids, hunts):
    """The cited hunts as the slim records kept with a nomination: [{hid, run_date, rank, title}].
    The id stays because the model's prose refers to hunts by it ("H4 and H9 share a campaign")."""
    by_id = {h["hid"]: h for h in hunts}
    return [{"hid": i, "run_date": by_id[i]["run_date"], "rank": by_id[i].get("rank"),
             "title": by_id[i].get("title")} for i in hunt_ids or [] if i in by_id]


def check(result, hunts, all_tables, columns):
    """Validate what the model cited against the hunts it was given.
    Returns (cleaned copy, issues). `hunts` must already be label()ed."""
    r = copy.deepcopy(result)
    known = {h["hid"] for h in hunts}
    haystack = _haystack(hunts)
    issues = []

    def real(ids, where):
        ids = ids or []
        good = [i for i in ids if i in known]
        if len(good) != len(ids):
            issues.append(f"dropped unknown hunt ids in {where}: {sorted(set(ids) - set(good))}")
        return good

    themes = []
    for t in r.get("themes") or []:
        t["hunt_ids"] = real(t.get("hunt_ids"), f"theme '{t.get('name')}'")
        t["attack_ids"] = [a for a in t.get("attack_ids") or [] if grounding._ATTACK_ID.match(str(a))]
        if t["hunt_ids"]:
            themes.append(t)
    r["themes"] = themes[:6]
    r["summary"] = grounding._scrub(str(r.get("summary") or ""), haystack, issues)
    for t in r["themes"]:
        for f in ("name", "why_recurring"):
            t[f] = grounding._scrub(str(t.get(f) or ""), haystack, issues)

    runners = []
    for x in r.get("runners_up") or []:
        x["hunt_ids"] = real(x.get("hunt_ids"), f"runner-up '{x.get('name')}'")
        if x["hunt_ids"]:
            runners.append(x)
    r["runners_up"] = runners[:3]
    for x in r["runners_up"]:
        for f in ("name", "reason"):
            x[f] = grounding._scrub(str(x.get(f) or ""), haystack, issues)

    n = r["nomination"]
    n["source_hunt_ids"] = real(n.get("source_hunt_ids"), "nomination")
    n["unsupported"] = not n["source_hunt_ids"]
    if n["unsupported"]:
        issues.append("the nomination cites no hunt from the window")
    n["attack"] = [a for a in n.get("attack") or [] if grounding._ATTACK_ID.match(str(a.get("id", "")))]
    tables = n.get("tables") or []
    n["tables"] = [t for t in tables if t in all_tables]
    n["unknown_tables"] = [t for t in tables if t not in all_tables]
    if n["unknown_tables"]:
        issues.append(f"tables not in the Advanced Hunting schema: {n['unknown_tables']}")
    for f in _TEXT_FIELDS:
        v = n.get(f)
        if isinstance(v, str):
            n[f] = grounding._scrub(v, haystack, issues)
        elif isinstance(v, list):
            n[f] = [grounding._scrub(x, haystack, issues) if isinstance(x, str) else x for x in v]
    rule = n.get("rule")
    if isinstance(rule, dict):
        listed = {a["id"] for a in n["attack"]}
        rule["techniques"] = [t for t in rule.get("techniques") or [] if t in listed]
        for f in _RULE_TEXT:
            v = rule.get(f)
            if isinstance(v, str):
                rule[f] = grounding._scrub(v, haystack, issues)
            elif isinstance(v, list):
                rule[f] = [grounding._scrub(x, haystack, issues) if isinstance(x, str) else x for x in v]
    n["starter_query"] = grounding.check_query(n.get("starter_query") or {}, haystack, issues, all_tables, columns)
    n["readiness"] = rule_readiness(n, columns)
    return r, issues


def _with_query(nom, kql):
    return dict(nom, starter_query=dict(nom.get("starter_query") or {}, kql=kql))


def _parsed(kql, columns):
    return kqlparse.check(kql, columns) if (kql or "").strip() else None


def rule_readiness(nom, columns):
    """The readiness verdict (huntagent/readiness.py) for the nominated query."""
    kql = (nom.get("starter_query") or {}).get("kql") or ""
    return readiness.check(nom, _parsed(kql, columns))


def repair_nomination(nom, hunts, all_tables, columns, ask=None):
    """One correction pass when the checker flagged the merged query, exactly as for a
    daily starter query, and also when the query is valid but not fit to be a rule: what
    the readiness check says a rewrite can clear goes to the same call and into the same
    strictly-cleaner comparison. Never raises; returns log lines ([] = nothing was flagged)."""
    sq = nom.get("starter_query") or {}

    def unready(_hunt, kql):
        return readiness.problems(_with_query(nom, kql), _parsed(kql, columns))

    asked = dict(sq, warnings=list(sq.get("warnings") or []) + sorted(unready(None, sq.get("kql") or "")))
    as_hunt = {"rank": 1, "title": nom.get("name"), "hypothesis": nom.get("rationale"), "starter_query": asked}
    notes = repair.run([as_hunt], _haystack(hunts), all_tables, columns, ask=ask, extra=unready)
    if as_hunt["starter_query"] is not asked:      # a repair was accepted; otherwise the query keeps its own warnings
        nom["starter_query"] = as_hunt["starter_query"]
        nom["readiness"] = rule_readiness(nom, columns)
    return notes


RULE_NOTE = (
    "The hunt above is a draft custom detection rule, not a one-off hunt. It runs unattended on a schedule and every "
    "row it returns is an alert, so a fault costs more here: a key that never joins is a rule that never fires, and a "
    "flag that only sorts floods the queue. Its `hypothesis` is the reason it was nominated: return that unchanged, "
    "and leave `look_for` and `follow_up` empty. Keep what Defender needs of a rule: no indicator values, relative "
    "`ago()` cutoffs and no dates, `Timestamp` and `ReportId` taken from the one event that should raise the alert, "
    "`DeviceId` when a Device table is read, a column that says who was hit, and the `lookback` it has now.")


def review_nomination(nom, hunts, all_tables, columns, ask=None):
    """The second reader (huntagent/review.py) for the merged query, as for a daily hunt. Its
    rewrite is used only if the rule is no less ready for it. Never raises; returns log lines."""
    sq = nom.get("starter_query") or {}
    as_hunt = {"rank": 1, "title": nom.get("name"), "lane": "detection rule", "hypothesis": nom.get("rationale"),
               "attack": nom.get("attack"), "tables": nom.get("tables"), "look_for": [], "follow_up": [],
               "blind_spots": nom.get("blind_spots") or [], "false_positives": nom.get("false_positives") or [],
               "iocs": [], "starter_query": sq}
    hyps = [as_hunt]
    notes = review.run(hyps, _haystack(hunts), all_tables, columns, ask=ask, note=RULE_NOTE)
    verdict = hyps[0].get("review")
    if verdict is None:
        return notes
    if verdict["revised"]:
        kql = hyps[0]["starter_query"]["kql"]
        worse = (readiness.problems(_with_query(nom, kql), _parsed(kql, columns))
                 - readiness.problems(nom, _parsed(sq.get("kql") or "", columns)))
        if worse:
            why = "the revised query no longer meets what a detection rule needs: " + "; ".join(sorted(worse))
            verdict = {"revised": False, "refused": why, "findings": [dict(f, fixed=False) for f in verdict["findings"]]}
            notes.append(f"#1: revision refused ({why})")
        else:
            nom.update(starter_query=hyps[0]["starter_query"], false_positives=hyps[0]["false_positives"],
                       blind_spots=hyps[0]["blind_spots"])
            nom["readiness"] = rule_readiness(nom, columns)
    nom["review"] = verdict
    return notes


def plant_nomination(nom, hunts, columns, action_types, **how):
    """The planted-row test (huntagent/planted.py) for the merged query, exactly as for a
    daily hunt. Never raises; returns a log line."""
    as_hunt = {"rank": 1, "title": nom.get("name"), "hypothesis": nom.get("rationale"), "attack": nom.get("attack"),
               "tables": nom.get("tables"), "false_positives": nom.get("false_positives"),
               "starter_query": nom.get("starter_query") or {}}
    return planted.apply(as_hunt, columns, action_types, _haystack(hunts), **how)


def hold(result, kit, today):
    """The roll-up for a week in which a kit is still open: the themes stand, and the
    nomination is demoted to a note on what is next in line. Nothing is repaired,
    tested or filed for it, and it is not recorded as nominated."""
    nom = result.get("nomination") or {}
    return dict(result, nomination=None, held={
        "kit": kit, "day": tracker.day(kit, today),
        "next": {k: nom.get(k) for k in ("name", "severity", "theme", "rationale", "source_hunt_ids")}})


def ask(prompt):
    return llm.rollup(prompt)
