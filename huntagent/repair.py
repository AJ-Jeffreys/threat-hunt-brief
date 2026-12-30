"""One repair pass for starter queries the query check flagged.

A warning on a card ("column not in the schema") leaves the analyst to fix the
query before the first run. Claude can usually fix it given the warning, word
for word as the parser or the text lint gave it, and the documented columns of
the tables the query reads, so flagged queries go back once. A repair is kept only if
it flags nothing the original did not, clears at least one thing the original
did, and adds no unverified indicator; otherwise the original ships with its
warning, exactly as before.
"""

import re

from . import grounding, literals, llm, schema


def flagged(hyps):
    """Hypotheses whose starter query exists and carries checker warnings."""
    return [h for h in hyps
            if ((h.get("starter_query") or {}).get("kql") or "").strip() and h["starter_query"].get("warnings")]


def build_prompt(hyps, all_tables, columns):
    blocks = []
    for h in hyps:
        sq = h["starter_query"]
        used = sorted({t for t in all_tables if re.search(rf"\b{t}\b", sq["kql"])}
                      | {new for old, new in grounding.DEPRECATED_TABLES.items()      # the columns to move to
                         if new in all_tables and re.search(rf"\b{old}\b", sq["kql"])})
        cols = schema.describe(columns, used) or "(no documented columns on file for these tables)"
        acts = schema.describe_action_types(literals.documented(), used)
        acts = f"\n\n<documented_action_types>\n{acts}\n</documented_action_types>" if acts else ""
        blocks.append(f"""<query rank="{h.get('rank')}">
Hunt: {h.get('title')}
Hypothesis: {h.get('hypothesis')}

Checker warnings:
{chr(10).join('- ' + w for w in sq['warnings'])}

<kql>
{sq['kql']}
</kql>

Why this query: {sq.get('why_this_query', '')}
Logic:
{chr(10).join('- ' + s for s in sq.get('logic') or [])}
Tuning:
{chr(10).join('- ' + s for s in sq.get('tuning') or [])}

<documented_columns>
{cols}
</documented_columns>{acts}
</query>""")
    return (f"Valid Advanced Hunting tables: {', '.join(sorted(all_tables))}\n\n" + "\n\n".join(blocks)
            + "\n\nReturn one repair per query above, keyed by its rank.")


def apply(hyps, repairs, haystack, all_tables, columns, extra=None):
    """Swap a repaired query in, in place, when it is strictly cleaner: every
    problem it has, the original had too, and at least one is gone. Problems are
    compared one by one (grounding.problems), never by counting warning lines.
    `extra(hypothesis, kql)` may add problems of the caller's own to both sides
    (the roll-up's rule readiness). Returns one log line per decision."""
    extra = extra or (lambda h, kql: set())
    by_rank = {r.get("rank"): r for r in repairs or [] if isinstance(r, dict)}
    notes = []
    for h in flagged(hyps):
        rank, old = h.get("rank"), h["starter_query"]
        fix = by_rank.get(rank)
        if not fix or not isinstance(fix.get("starter_query"), dict):
            notes.append(f"#{rank}: no repair returned, original kept")
            continue
        issues = []
        new = grounding.check_query(fix["starter_query"], haystack, issues, all_tables, columns)
        before = grounding.problems(old["kql"], all_tables, columns) | extra(h, old["kql"])
        after = grounding.problems(new["kql"], all_tables, columns) | extra(h, new["kql"])
        if not new["kql"].strip():
            notes.append(f"#{rank}: repair was empty, original kept")
        elif issues:
            notes.append(f"#{rank}: repair added an unverified indicator, original kept")
        elif not after < before:
            notes.append(f"#{rank}: repair is not cleaner (still or newly flagged: {'; '.join(sorted(after))}), "
                         "original kept")
        else:
            gone = sorted(before - after)       # the card claims only what actually went away
            # which check to name under the corrected query: the one that refused the original,
            # or none of them when all it had was advice (a long lookback, search *)
            by = old.get("check") if old.get("rejected") or old.get("check") == "text" else None
            new["repaired"] = {"fixed": gone, "note": str(fix.get("change_note") or ""), "check": by}
            h["starter_query"] = new
            notes.append(f"#{rank}: repaired ({'; '.join(gone)})")
    return notes


def run(hyps, haystack, all_tables, columns, ask=None, extra=None):
    """The whole pass, as the daily run calls it. Never raises: if the call
    fails, every query stays as it was. Returns log lines ([] = nothing flagged)."""
    todo = flagged(hyps)
    if not todo:
        return []
    try:
        fixes, _meta = (ask or llm.repair)(build_prompt(todo, all_tables, columns))
    except llm.LLMError as ex:
        return [f"repair call failed, originals kept: {ex}"]
    return apply(hyps, fixes, haystack, all_tables, columns, extra)
