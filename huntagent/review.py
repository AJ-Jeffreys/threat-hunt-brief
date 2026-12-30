"""A second reader for the day's hunts, before they are sent.

The call that writes the brief chooses three hunts and writes each card and
query in one pass, and until 2026-12-28 nothing read the result for sense: the
checks that follow say a query is valid KQL and runs, not that it hunts what
its card says. A hand review of one hunt that day found 13 logic faults (the
card promised steps the query never did, an allowlist by file name alone,
"within an hour" counted in clock hours, a DLL's hash looked for among created
processes), and an audit found the same kinds through the stored hunts.

So the hunts go to a second Claude call whose only job is to find such faults
and rewrite the hunt without them. It works to the same rules as the writer
(prompts/query_logic.md) and is shown what code already found
(huntagent/logic.py). It may change the query, its explanation and the parts
of the card that have to agree with it: the hypothesis sentence, `look_for`,
`follow_up`, `blind_spots` and the false positives. It may not change what the
hunt is about, its sources, its ATT&CK mapping or its indicators.

A revision is kept only if it passes what the original passed: no indicator
that is not in the day's intel, and not rejected by the parser or the engine
when the original was not (one repair attempt first). Otherwise the hunt goes
out as written, with the reviewer's findings shown as open. Like the repair
pass, this never raises: whatever goes wrong, the brief goes out.
"""

import copy

from . import grounding, literals, llm, repair, schema

SEVERITIES = ("high", "medium", "low")
MAX_FINDINGS = 20
_LISTS = ("look_for", "follow_up", "blind_spots", "false_positives")


def reviewable(hyps):
    """Hypotheses that have a starter query to read."""
    return [h for h in hyps if ((h.get("starter_query") or {}).get("kql") or "").strip()]


def _bullets(items, numbered=False):
    items = [str(i) for i in items or [] if str(i or "").strip()]
    if not items:
        return "(none)"
    return "\n".join(f"{n}. {i}" if numbered else f"- {i}" for n, i in enumerate(items, 1))


def code_findings(h, all_tables, columns):
    """What the query check and the logic check already say about a hunt, as lines for the reviewer."""
    sq = h.get("starter_query") or {}
    return (list(sq.get("warnings") or []) + list(sq.get("logic_check") or [])
            + [f["text"] for f in grounding.card_findings(h, all_tables, columns)])


def build_prompt(hyps, all_tables, columns, action_types=None, note=""):
    blocks = []
    for h in reviewable(hyps):
        sq = h["starter_query"]
        attack = ", ".join(f"{a.get('id')} {a.get('name', '')}".strip() for a in h.get("attack") or [])
        iocs = "\n".join(f"- {i.get('type')}: {i.get('value')} ({i.get('context', '')})" for i in h.get("iocs") or [])
        blocks.append(f"""<hunt rank="{h.get('rank')}">
Title: {h.get('title')}
Lane: {h.get('lane', '')}
Hypothesis: {h.get('hypothesis')}
Why today: {h.get('why_today', '')}
ATT&CK: {attack or '-'}

look_for (what the card says the starter query checks):
{_bullets(h.get('look_for'), numbered=True)}

follow_up (what the card leaves to the analyst):
{_bullets(h.get('follow_up'))}

blind_spots:
{_bullets(h.get('blind_spots'))}

false_positives:
{_bullets(h.get('false_positives'))}

Indicators on the card (checked against the day's intel: use these values and no others):
{iocs or '(none)'}

<kql>
{sq['kql']}
</kql>

why_this_query: {sq.get('why_this_query', '')}
logic:
{_bullets(sq.get('logic'))}
tuning:
{_bullets(sq.get('tuning'))}

What code already found in this hunt (settle each one in your revision, or say in a finding why it stands):
{_bullets(code_findings(h, all_tables, columns)).replace('(none)', '(nothing)')}
</hunt>""")
    listed = schema.describe(columns, all_tables) or "(no documented columns on file)"
    acts = schema.describe_action_types(action_types, all_tables)
    acts = f"\n\n<action_types>\n{acts}\n</action_types>" if acts else ""
    return (f"<table_columns>\nEvery column each table has, from Microsoft Learn. A column is a string unless a type "
            f"follows it in brackets.\n{listed}\n</table_columns>{acts}\n\n" + "\n\n".join(blocks)
            + "\n\nReview every hunt above and return one review per hunt, keyed by its rank."
            + (f"\n\n{note}" if note else ""))


def _findings(raw, haystack):
    out = []
    for f in raw or []:
        if not isinstance(f, dict) or not str(f.get("problem") or "").strip():
            continue
        out.append({"severity": f.get("severity") if f.get("severity") in SEVERITIES else "medium",
                    "problem": grounding._scrub(" ".join(str(f["problem"]).split()), haystack, []),
                    "fixed": bool(f.get("fixed")),
                    "note": grounding._scrub(" ".join(str(f.get("note") or "").split()), haystack, [])})
    out.sort(key=lambda f: SEVERITIES.index(f["severity"]))      # stable: the reviewer's order within a severity
    return out[:MAX_FINDINGS]


def _open(findings):
    return [dict(f, fixed=False) for f in findings]


def _candidate(h, r, haystack, all_tables, columns):
    """The hunt as the reviewer rewrote it -> (a copy, None), or (None, why it cannot be used)."""
    issues = []
    sq = grounding.check_query(r["starter_query"], haystack, issues, all_tables, columns)
    if not sq["kql"].strip():
        return None, "the revision had no query"
    new = copy.deepcopy(h)
    if isinstance(r.get("hypothesis"), str) and r["hypothesis"].strip():
        new["hypothesis"] = grounding._scrub(r["hypothesis"], haystack, issues)
    for field in _LISTS:
        items = r.get(field)
        if isinstance(items, list) and (items or field != "look_for"):      # a card keeps its steps
            new[field] = [grounding._scrub(x, haystack, issues) for x in items if isinstance(x, str) and x.strip()]
    if issues:
        return None, "the revision added an indicator that is not in the day's intel"
    new["starter_query"] = sq
    return new, None


def apply(hyps, reviews, haystack, all_tables, columns, fix=None):
    """Take the reviews into the hunts. An accepted revision replaces its hunt in `hyps` (the
    list is changed in place); every reviewed hunt gets `review` = {"revised", "findings"}, plus
    "refused" when a revision was offered and could not be used. `fix(hunts, haystack, tables,
    columns)` is the repair pass given to revisions the query check rejected (repair.run).
    Returns one log line per decision."""
    by_rank = {r.get("rank"): r for r in reviews or [] if isinstance(r, dict)}
    notes, pending = [], []
    for i, h in enumerate(hyps):
        r = by_rank.get(h.get("rank"))
        if r is None or h not in reviewable([h]):
            continue
        found = _findings(r.get("findings"), haystack)
        new, why = (None, None)
        if r.get("revised") and isinstance(r.get("starter_query"), dict):
            new, why = _candidate(h, r, haystack, all_tables, columns)
        if new is None:
            h["review"] = dict({"revised": False, "findings": _open(found)}, **({"refused": why} if why else {}))
            notes.append(f"#{h.get('rank')}: " + (f"revision refused ({why}), " if why else "not revised, ")
                         + f"{len(found)} finding(s) left open")
            continue
        pending.append((i, new, found))
    broken = [new for _, new, _ in pending if new["starter_query"].get("rejected")]
    if broken:      # a rewrite can break a query that was valid: one repair before it is judged
        notes += [f"revision {n}" for n in (fix or repair.run)(broken, haystack, all_tables, columns)]
    for i, new, found in pending:
        old, sq = hyps[i], new["starter_query"]
        if sq.get("rejected") and not old["starter_query"].get("rejected"):
            why = "the revised query did not pass the query check: " + "; ".join(sq.get("warnings") or [])[:300]
            old["review"] = {"revised": False, "findings": _open(found), "refused": why}
            notes.append(f"#{old.get('rank')}: revision refused ({why}), {len(found)} finding(s) left open")
            continue
        new["review"] = {"revised": True, "findings": found}
        hyps[i] = new
        fixed = sum(1 for f in found if f["fixed"])
        notes.append(f"#{new.get('rank')}: revised ({fixed} fixed, {len(found) - fixed} left open)")
    return notes


def run(hyps, haystack, all_tables, columns, ask=None, fix=None, note=""):
    """The whole pass, as the daily run calls it. Never raises: if the call fails, every hunt
    stays as it was written. `note` is added to the request (the roll-up says its query is a
    rule). Returns log lines ([] = no hunt had a query to read)."""
    todo = reviewable(hyps)
    if not todo:
        return []
    try:
        reviews, meta = (ask or llm.review)(build_prompt(todo, all_tables, columns, literals.documented(), note))
    except llm.LLMError as ex:
        return [f"review call failed, hunts sent as written: {ex}"]
    return apply(hyps, reviews, haystack, all_tables, columns, fix) + [f"review call took {meta.get('seconds')}s"]
