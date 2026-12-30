"""The hunt library: every emailed hunt as a .kql file that pastes straight
into Advanced Hunting, with the brief's context in comments above the query;
the detection each Friday roll-up nominated, as a draft under nominations/;
and INDEX.md (nominations, then hunts newest first, then by ATT&CK technique).

The library is derived from hunt.db and rewritten in full on every export, so
it can be deleted and rebuilt at any time (`python3 tools/export_library.py`).
"""

import re
import textwrap
from collections import defaultdict
from pathlib import Path

from . import grounding, kqlparse, planted, readiness, state

WIDTH = 100
# files this module writes: a rebuild may delete these, and only these, when they are no longer current
_OURS = re.compile(r"^(?:\d{4}-\d{2}/\d{4}-\d{2}-\d{2}_\d+_[a-z0-9-]*|nominations/\d{4}-W\d{2}_[a-z0-9-]*)\.kql$")
_LEGACY_NOTE = re.compile(r"redacted ungrounded ipv4 in query: (\S+)")


def slug(title, n=60):
    s = re.sub(r"[^a-z0-9]+", "-", (title or "").lower()).strip("-")
    return s if len(s) <= n else s[:n].rsplit("-", 1)[0].strip("-")


def _restore_legacy_redactions(kql, notes):
    """Before 2026-12-23 the IOC gate replaced non-routable addresses (cloud
    metadata, loopback, RFC 1918) in queries with a placeholder. The stored note
    says what was removed, so put it back, but only when every removal in the
    query was the same internal address: anything else stays a placeholder."""
    removed = {m.group(1) for n in notes or [] for m in [_LEGACY_NOTE.search(n)] if m}
    if len(removed) != 1 or grounding.KQL_REDACTED not in kql:
        return kql
    value = removed.pop()
    return kql.replace(grounding.KQL_REDACTED, value) if grounding._internal_ip(value) else kql


def _comment(label, text, out):
    """Append `// label: text`, wrapped; newlines in the text can't end the comment."""
    text = " ".join(str(text or "").split())
    if not text:
        return
    for ln in textwrap.wrap(f"{label}: {text}" if label else text, WIDTH - 3, subsequent_indent="  ",
                            break_long_words=True, break_on_hyphens=False):
        out.append("// " + ln)


def _comment_list(label, items, out, numbered=False):
    items = [i for i in items or [] if str(i or "").strip()]
    if not items:
        return
    out.append(f"// {label}:")
    for n, item in enumerate(items, 1):
        item = re.sub(r"^\s*\d+[.)]\s*", "", str(item)) if numbered else item    # the model often numbers them itself
        _comment("", f"{n}. {item}" if numbered else f"- {item}", out)


def _logic(findings, out):
    """What the logic check read off the query (huntagent/logic.py)."""
    if findings:
        _comment_list(f"Logic check ({len(findings)} to fix or accept before relying on this query)", findings, out)


def _review(review, out):
    """What the review call did with the hunt before it was sent (huntagent/review.py). Faults it
    fixed are no longer in the query, so only their count is kept; open ones are listed."""
    if not isinstance(review, dict):
        return
    found = review.get("findings") or []
    fixed = sum(1 for f in found if f.get("fixed"))
    left = [f for f in found if not f.get("fixed")]
    said = ([f"{fixed} logic fault{'' if fixed == 1 else 's'} fixed"] if fixed else []) \
        + ([f"{len(left)} left open"] if left else [])
    _comment("Reviewed before sending", ", ".join(said) or "no logic fault found", out)
    for f in left:
        _comment("", f"- Open: {f.get('problem', '')} {f.get('note', '')}".rstrip(), out)


def path_for(h):
    return f"{h['run_date'][:7]}/{h['run_date']}_{h.get('rank')}_{slug(h.get('title'))}.kql"


def query_of(h):
    sq = h.get("starter_query") or {}
    return _restore_legacy_redactions(sq.get("kql") or "", h.get("_grounding"))


def lint_of(h, all_tables, columns):
    return grounding.lint_kql(query_of(h), all_tables, columns)


# how a file names the check that looked at its query (grounding.inspect)
_CHECK = {"parser": "Query check (Microsoft's KQL parser)", "text": "Static check",
          "engine": "Query check (run on a local Kusto engine, empty tables)"}
_NOT_RUN = "not executed"
_RAN_EMPTY = "run only on empty tables, never on real data"
_RAN_PLANTED = "run only on empty tables and on synthetic test rows, never on real data"


def _provenance(ran, sq):
    return (_RAN_PLANTED if sq.get("planted") else _RAN_EMPTY) if ran else _NOT_RUN


def _planted(sq, out):
    """What the planted-row test showed on the day (huntagent/planted.py), with the story each set of rows tells."""
    result = sq.get("planted") or {}
    if not result.get("attack"):
        return
    _comment(f"Planted-row test ({result.get('tested', '?')})", planted.summary(result)
             + ". The rows are synthetic and model-written: a match shows the logic hangs together, no more.", out)
    _comment("  attack rows", result["attack"].get("story"), out)
    if result.get("benign"):
        _comment("  benign rows", result["benign"].get("story"), out)


def render_hunt(h, all_tables, columns):
    """-> (path relative to the library root, file text)."""
    sq = h.get("starter_query") or {}
    kql = query_of(h)
    cov = h.get("coverage") or {}
    out = [f"// Hunt Brief {h['run_date']} #{h.get('rank')} · {h.get('lane', '')} · "
           f"{h.get('priority', '?')} priority · {h.get('confidence', '?')} confidence"]
    _comment("", h.get("title"), out)
    out.append("//")
    _comment("Hypothesis", h.get("hypothesis"), out)
    _comment("ATT&CK", ", ".join(f"{a.get('id')} {a.get('name', '')}".strip() for a in h.get("attack") or []), out)
    _comment("Tables", ", ".join(h.get("tables") or []), out)
    _comment("Hunt Pack", f"{cov.get('status', 'n/a')}. {cov.get('note', '')}", out)
    for s in h.get("sources") or []:
        _comment("Source", f"{s.get('label', '')} {s.get('url', '')}", out)
    out.append("//")
    _comment("Why this query", sq.get("why_this_query"), out)
    _comment_list("Logic", sq.get("logic"), out, numbered=True)
    _comment_list("Tune before / after the first run", sq.get("tuning"), out)
    _comment_list("Likely false positives", h.get("false_positives"), out)
    _comment_list("Follow up by hand (not in this query)", h.get("follow_up"), out)
    _comment_list("What this hunt cannot see", h.get("blind_spots"), out)
    out.append("//")
    verdict = grounding.inspect(kql, all_tables, columns)
    _comment(_CHECK[verdict["check"]], "; ".join(verdict["warnings"]) or "clean", out)
    _logic(verdict.get("logic_check"), out)
    _review(h.get("review"), out)
    if (sq.get("repaired") or {}).get("note"):
        _comment("Auto-corrected before sending", sq["repaired"]["note"], out)
    _planted(sq, out)
    out.append(f"// Generated by hunt-agent and {_provenance(grounding.ran(verdict), sq)}: "
               "run and validate it before relying on it.")
    return path_for(h), "\n".join(out) + "\n\n" + kql + "\n"


def _cell(text):
    return " ".join(str(text or "").split()).replace("|", "\\|")


def nomination_path(week, nom):
    return f"nominations/{week}_{slug(nom.get('name'))}.kql"


def render_nomination(week, nom, sources):
    """The detection a roll-up nominated, as a commented .kql draft -> (path relative to the library
    root, text). `sources` are the hunts it was merged from: [{run_date, rank, title}]."""
    sq = nom.get("starter_query") or {}
    out = [f"// Hunt Roll-up {week} · detection to build next · {nom.get('severity', '?')} severity"]
    _comment("", nom.get("name"), out)
    out.append("//")
    _comment("Why this one", nom.get("rationale"), out)
    _comment("ATT&CK", ", ".join(f"{a.get('id')} {a.get('name', '')}".strip() for a in nom.get("attack") or []), out)
    _comment("Tables", ", ".join(nom.get("tables") or []), out)
    _comment_list("Merged from", [(f"{s['hid']} · " if s.get("hid") else "")
                                  + f"{s.get('run_date')} #{s.get('rank')} {s.get('title')}" for s in sources or []], out)
    out.append("//")
    _comment("Why this query", sq.get("why_this_query"), out)
    _comment_list("Logic", sq.get("logic"), out, numbered=True)
    _comment_list("Tune before / after the first run", sq.get("tuning"), out)
    _comment_list("Likely false positives", nom.get("false_positives"), out)
    _comment_list("What this rule cannot see", nom.get("blind_spots"), out)
    _comment_list("Validate before promoting to a detection rule", nom.get("validation_steps"), out, numbered=True)
    out.append("//")
    _comment(_CHECK.get(sq.get("check"), _CHECK["text"]), "; ".join(sq.get("warnings") or []) or "clean", out)
    _logic(sq.get("logic_check"), out)
    _review(nom.get("review"), out)
    if (sq.get("repaired") or {}).get("note"):
        _comment("Auto-corrected before sending", sq["repaired"]["note"], out)
    _planted(sq, out)
    sheet = readiness.sheet_lines(nom)
    if sheet:       # the settings for Defender's custom detection wizard, as the Friday email lists them
        out.append("//")
        for line in sheet:
            indent = len(line) - len(line.lstrip())
            for n, part in enumerate(textwrap.wrap(line.strip(), WIDTH - 5 - indent, break_on_hyphens=False)):
                out.append("// " + " " * (indent + (2 if n else 0)) + part)
    out.append(f"// A draft generated by hunt-agent and {_provenance(grounding.ran(sq), sq)}: "
               "the allowlists, severity and playbook are yours.")
    return nomination_path(week, nom), "\n".join(out) + "\n\n" + (sq.get("kql") or "") + "\n"


def render_index(hunts, all_tables, columns, nominations=()):
    hunts = sorted(hunts, key=lambda h: (h["run_date"], -(h.get("rank") or 0)), reverse=True)
    lines = ["# Hunt library", ""]
    if nominations:
        lines += ["## Detections to build", "",
                  "One per Friday roll-up: the behavior that kept recurring, with the best starter queries merged "
                  "into one draft.", ""]
        lines += [f"- {week}: [{_cell(nom.get('name'))}]({nomination_path(week, nom)}) · "
                  f"{nom.get('severity', '?')} severity · merged from {len(sources or [])} hunts"
                  for week, nom, sources in sorted(nominations, key=lambda n: n[0], reverse=True)]
        lines += ["", "## Hunts", ""]
    lines += [f"{len(hunts)} starter queries from the daily Hunt Brief, newest first. Every query is generated and "
              "has never run on real data: run and validate it before relying on it. This folder is rebuilt from "
              "`state/hunt.db` "
              "by each daily run; `python3 tools/export_library.py` rebuilds it by hand.", "",
              "| Date | # | Hunt | Lane | ATT&CK | Hunt Pack | Query check |", "|---|---|---|---|---|---|---|"]
    by_tech = defaultdict(list)
    for h in hunts:
        ids = [a.get("id") for a in h.get("attack") or [] if a.get("id")]
        check = "clean" if not lint_of(h, all_tables, columns) else "flagged"
        lines.append(f"| {h['run_date']} | {h.get('rank')} | [{_cell(h.get('title'))}]({path_for(h)}) | "
                     f"{_cell(h.get('lane'))} | {', '.join(ids)} | {(h.get('coverage') or {}).get('status', 'n/a')} "
                     f"| {check} |")
        for a in h.get("attack") or []:
            if a.get("id"):
                by_tech[(a["id"], a.get("name", ""))].append(h)
    lines += ["", "## By technique", ""]
    merged = defaultdict(list)                 # one line per id even if the name was written two ways
    names = {}
    for (tid, name), hs in by_tech.items():
        merged[tid] += hs
        names.setdefault(tid, name)
    for tid in sorted(merged, key=lambda t: (-len(merged[t]), t)):
        hs = merged[tid]
        refs = ", ".join(f"[{h['run_date']} #{h.get('rank')}]({path_for(h)})" for h in hs)
        lines.append(f"- **{tid}** {_cell(names[tid])} · {len(hs)} hunt{'s' if len(hs) != 1 else ''}: {refs}")
    return "\n".join(lines) + "\n"


def export(hunts, root, all_tables, columns, nominations=()):
    """Write one .kql per hunt that has a query, one per nomination ([(week, nomination, sources)]),
    and INDEX.md. Returns the number of hunts written."""
    root = Path(root)
    with_query = [h for h in hunts if query_of(h).strip()]
    kqlparse.check_many([query_of(h) for h in with_query], columns)    # one parser run for the whole library
    files = [render_hunt(h, all_tables, columns) for h in with_query]
    files += [render_nomination(week, nom, sources) for week, nom, sources in nominations]
    for rel, text in files:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    root.mkdir(parents=True, exist_ok=True)
    current = {rel for rel, _ in files}
    for path in root.rglob("*.kql"):     # a resend changed a title or a nomination: drop the file of the old one
        rel = path.relative_to(root).as_posix()
        if rel not in current and _OURS.match(rel):
            path.unlink()
    (root / "INDEX.md").write_text(render_index(with_query, all_tables, columns, nominations))
    return len(with_query)


def rebuild(con, root, all_tables, columns):
    """The whole library from the database: every emailed hunt and every emailed nomination."""
    nominations = [(r["week"], r["payload"]["nomination"], r["payload"].get("sources") or [])
                   for r in state.sent_rollups(con) if r["payload"].get("nomination")]
    return export(state.hunts_between(con, "0000-00-00", "9999-99-99"), root, all_tables, columns, nominations)
