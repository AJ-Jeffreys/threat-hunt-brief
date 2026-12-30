"""HTML email. Every string that came from a feed or from the model is
escaped (feed text is attacker-controllable), hrefs are limited to http(s),
and IOCs are displayed defanged so a stray click can't hit them."""

import re
from datetime import date
from html import escape

from . import grounding, kit, planted, readiness, tracker

PRIORITY_COLOR = {"high": "#b42318", "medium": "#b54708", "low": "#475467"}
DEFANG_TYPES = {"url", "domain", "ipv4", "email"}   # clickable/resolvable; file names and hashes aren't
COVERAGE_LABEL = {"gap": ("Gap in your detections", "#b42318"), "partial": ("Partial coverage", "#b54708"),
                  "covered": ("Already covered", "#067647"), "n/a": ("Coverage n/a", "#475467")}


def e(s):
    return escape(str(s if s is not None else ""), quote=True)


def defang(value):
    """hxxp scheme + [.] in the host only (paths like /x.hta stay readable).
    Hashes are not clickable and are returned unchanged."""
    if re.fullmatch(r"[a-fA-F0-9]{32,64}", value):
        return value
    # feeds often ship values already defanged: refang first so we never emit [[.]]
    value = re.sub(r"(?i)^hxxp", "http", re.sub(r"\[\.\]|\(\.\)|\{\.\}", ".", value))
    m = re.match(r"(?i)^(https?)(://)([^/?#]*)(.*)$", value)
    if m:
        return m.group(1).lower().replace("http", "hxxp") + m.group(2) + m.group(3).replace(".", "[.]") + m.group(4)
    host, sep, rest = value.partition("/")
    return host.replace(".", "[.]") + sep + rest


def safe_href(url):
    return e(url) if re.match(r"(?i)^https?://", url or "") else "#"


def attack_link(tid):
    path = tid.replace(".", "/")
    return f'<a href="https://attack.mitre.org/techniques/{e(path)}/" style="color:#1d4ed8">{e(tid)}</a>'


def chip(text, color):
    return (f'<span style="display:inline-block;padding:2px 8px;margin:0 4px 4px 0;border-radius:10px;'
            f'font-size:12px;color:#fff;background:{color}">{e(text)}</span>')


def _list(items):
    items = [i for i in items or [] if i]
    if not items:
        return ""
    return "<ul style='margin:4px 0 8px 18px;padding:0'>" + "".join(
        f"<li style='margin:2px 0'>{e(i)}</li>" for i in items) + "</ul>"


def _sources(ids, registry):
    out = []
    for i in ids:
        r = registry.get(i)
        if r:
            out.append(f'<a href="{safe_href(r["url"])}" style="color:#1d4ed8">{e(i)}: {e(r["label"])}</a>')
    return "<br>".join(out)


def vt_badge(v):
    """One line of VirusTotal context under an IOC. The link goes to VT's
    report page (never to the IOC itself) and only ever to virustotal.com."""
    link = v.get("link") or ""
    href = e(link) if link.startswith("https://www.virustotal.com/gui/") else None
    a = (f' <a href="{href}" style="color:#1d4ed8">report ↗</a>' if href else "")
    style = "font-size:12px;color:#475467"
    if v["status"] == "not_found":
        return f"<span style='{style}'>VT: not in VirusTotal (unseen: possibly fresh infrastructure)</span>"
    if v["status"] != "ok":
        return f"<span style='{style}'>VT skipped ({e(v['status'])}){a}</span>"
    s = v["summary"]
    mal, total = s["malicious"], s["total"]
    color = "#b42318" if mal >= 5 else "#b54708" if mal + s.get("suspicious", 0) >= 1 else "#475467"
    bits = [f"<b style='color:{color}'>VT {mal}/{total} malicious</b>"]
    if s.get("suspicious"):
        bits.append(f"{s['suspicious']} suspicious")
    if s.get("label"):
        bits.append(e(s["label"]))
    if s.get("first_seen"):
        bits.append(f"{e(s.get('first_seen_label', 'first seen'))} {e(s['first_seen'])}")
    if s.get("detail"):
        bits.append(e(s["detail"]))
    if v.get("cached"):
        bits.append("cached")
    return f"<span style='{style}'>" + " · ".join(bits) + a + "</span>"


PARSER = "Microsoft's KQL parser"
ENGINE = "A local Kusto engine"
_CHECKS = {"parser": PARSER, "engine": ENGINE, "text": "Static check"}
_RED = "<div style='color:#b42318;font-size:12px;margin:4px 0'>"
_GREEN = "<div style='color:#067647;font-size:12px;margin:4px 0'>"


def provenance(sq):
    """How far a starter query got, for the label next to it. A query is called
    run only when the local engine executed it, and then only on empty tables
    and, for a query that had the planted test, on synthetic rows."""
    if grounding.ran(sq):
        return ("generated; it has run only on empty tables" + (" and on synthetic test rows" if sq.get("planted") else "")
                + ", never on real data")
    return "generated, not executed"


_AMBER = "<div style='color:#b54708;font-size:12px;margin:4px 0'>"
_GREY = "<div style='color:#475467;font-size:12px;margin:2px 0 2px 14px'>"


def planted_block(sq):
    """What the planted-row test showed (huntagent/planted.py): the result, the two
    stories the rows tell, and what a result on model-written rows can and cannot show."""
    result = (sq or {}).get("planted")
    if not result or not result.get("attack"):
        return ""
    line, verdict, benign = planted.summary(result), result.get("verdict"), result.get("benign")
    if verdict == "missed":
        head = (f"{_RED}⚠ Planted-row test: {e(line)}. Either the query misses a textbook case of this hunt or the "
                "test rows differ from what it expects: read the logic before you run it.</div>")
    elif verdict == "matched_both":
        head = (f"{_AMBER}Planted-row test: {e(line)}. Expect results like the benign one when you run it, "
                "and tune for them.</div>")
    else:
        head = f"{_GREEN}Planted-row test: {e(line)}.</div>"
    stories = f"{_GREY}<b>Attack rows:</b> {e(result['attack'].get('story'))}</div>"
    if benign:
        stories += f"{_GREY}<b>Benign rows:</b> {e(benign.get('story'))}</div>"
    return (head + stories + f"{_GREY}The rows are synthetic: Claude wrote them from the hunt's description and the "
            "query's settings, without seeing the query's logic. A match shows the logic hangs together, "
            "not that it fires on real telemetry.</div>")


def logic_block(sq):
    """What the logic check read off the query (huntagent/logic.py): one finding per line. These are about
    whether a valid query hunts well, so they are never worded as a rejection."""
    found = (sq or {}).get("logic_check") or []
    if not found:
        return ""
    n = len(found)
    return (f"{_AMBER}⚠ Logic check: {n} thing{'' if n == 1 else 's'} in this query's logic to fix or accept "
            "before you rely on it:"
            + "".join(f"<div style='margin-left:14px'>· {e(line)}</div>" for line in found) + "</div>")


FIXES_SHOWN = 6


def _faults(n):
    return f"{n} logic fault{'' if n == 1 else 's'}"


def review_block(review):
    """What the review call did with a hunt (huntagent/review.py). Fixed faults are listed so the analyst can
    see what changed between the writer's draft and what they are reading; open ones are theirs to weigh."""
    if not isinstance(review, dict):
        return ""
    found = review.get("findings") or []
    fixed, left = [f for f in found if f.get("fixed")], [f for f in found if not f.get("fixed")]
    head = "Reviewed before sending (a second Claude call read this hunt for logic faults)"
    if not found and not review.get("refused"):
        return f"{_GREY.replace('margin:2px 0 2px 14px', 'margin:4px 0')}{head}: no logic fault found.</div>"
    said = []
    if fixed:
        said.append(f"{_faults(len(fixed))} fixed")
    if left:
        said.append(f"{len(left)} left open")
    out = f"<div style='color:#475467;font-size:12px;margin:4px 0'>{head}: {e(', '.join(said) or 'nothing changed')}."
    if review.get("refused"):
        out += f" Its rewrite was not used, so the hunt is sent as written: {e(review['refused'])}."
    out += "</div>"
    for f in fixed[:FIXES_SHOWN]:
        out += f"{_GREY}· Fixed: {e(f.get('problem'))} {e(f.get('note'))}</div>"
    if len(fixed) > FIXES_SHOWN:
        out += f"{_GREY}· and {len(fixed) - FIXES_SHOWN} more fixed</div>"
    for f in left:
        out += (f"<div style='color:#b54708;font-size:12px;margin:2px 0 2px 14px'>· Open: {e(f.get('problem'))} "
                f"{e(f.get('note'))}</div>")
    return out


def query_block(sq):
    """Starter KQL + the reasoning behind it. The label and the line under it
    claim the stage the query reached (`check`, see grounding.inspect) and no
    more: parsed, or run on empty tables. No query here has seen real data."""
    if not sq or not sq.get("kql"):
        return ""
    stage, warnings = sq.get("check"), sq.get("warnings") or []
    checked = stage in ("parser", "engine")
    rejected = checked and sq.get("rejected", bool(warnings))       # hunts stored before `rejected` existed
    warn = ""
    if rejected:
        warn = (f"{_RED}⚠ {e(_CHECKS[stage])} rejected this query:"
                + "".join(f"<div style='margin-left:14px'>{e(w)}</div>" for w in warnings) + "</div>")
    elif stage == "engine":
        warn = (f"{_GREEN}Ran without error on a local Kusto engine, against empty tables with the documented "
                "Defender schema. That shows it executes, not that it would match anything.</div>")
    elif stage == "parser":
        warn = (f"{_GREEN}Parsed and schema-checked by {e(PARSER)}: "
                "valid KQL for the documented tables and columns.</div>")
    if warnings and not rejected:
        warn += f"{_RED}⚠ {'Check before running' if checked else 'Static check'}: " + e("; ".join(warnings)) + "</div>"
    if sq.get("repaired"):
        fixed = sq["repaired"]
        by = _CHECKS.get(fixed["check"] if "check" in fixed else stage or "text", "The query check")
        warn += (f"<div style='color:#475467;font-size:12px;margin:4px 0'>{e(by)} "
                 "flagged this query (" + e("; ".join(fixed.get("fixed") or []))
                 + ") and it was auto-corrected before sending. " + e(fixed.get("note")) + "</div>")
    warn += logic_block(sq)
    warn += planted_block(sq)
    # A nomination shows the query to paste (huntagent/kit.py): a comment-free copy when one was verified.
    copy = kit.copy_note(sq) if "paste" in sq else ""
    copy = f"<div style='color:#475467;font-size:12px;margin:4px 0'>{e(copy)}</div>" if copy else ""
    shown = kit.pasted(sq) if "paste" in sq else sq["kql"]
    logic = ""
    if sq.get("logic"):
        logic = ("<div style='margin-top:6px'><b>How the logic works:</b><ol style='margin:4px 0 6px 20px;padding:0'>"
                 + "".join(f"<li style='margin:2px 0'>{e(step)}</li>" for step in sq["logic"]) + "</ol></div>")
    tuning = f"<div><b>Tune before / after the first run:</b>{_list(sq.get('tuning'))}</div>" if sq.get("tuning") else ""
    return f"""
  <div style="margin:10px 0 6px;border-left:3px solid #1d4ed8;padding-left:10px">
    <div><b>Starter query</b> <span style="font-size:12px;color:#667085">(Defender Advanced Hunting KQL,
      {e(provenance(sq))}: run and validate it before relying on it)</span></div>
    {warn}
    <pre style="background:#0f172a;color:#e2e8f0;padding:10px 12px;border-radius:8px;font-size:12px;
      line-height:1.4;white-space:pre-wrap;word-break:break-word;margin:6px 0">{e(shown)}</pre>
    {copy}
    <p style="margin:6px 0"><b>Why this query:</b> {e(sq.get('why_this_query'))}</p>
    {logic}
    {tuning}
  </div>"""


def _code(names):
    return " ".join(f"<code style='background:#f2f4f7;padding:1px 5px;border-radius:4px'>{e(t)}</code>" for t in names)


def _tables(h):
    """The hunt's tables. When the query check recorded which ones the starter query reads, they are
    shown apart from the ones only the follow up steps need."""
    listed = h.get("tables") or []
    reads = (h.get("starter_query") or {}).get("reads")
    if reads is None:
        return _code(listed)
    rest = [t for t in listed if t not in reads]
    return ("<span style='color:#475467'>in the starter query</span> " + (_code(reads) or "-")
            + (f" <span style='color:#475467'>· for the follow up</span> {_code(rest)}" if rest else ""))


def card_lists(h, what="hunt"):
    """(the label over `look_for`, the blocks that follow the query): a hunt written since `follow_up`
    exists says which steps the query does and which are the analyst's; an older one has one list."""
    if "follow_up" not in h and "blind_spots" not in h:
        return "Look for:", ""
    after = ""
    if h.get("follow_up"):
        after += f"<div><b>Follow up by hand</b> (not in the starter query):{_list(h['follow_up'])}</div>"
    if h.get("blind_spots"):
        after += f"<div><b>What this {what} cannot see:</b>{_list(h['blind_spots'])}</div>"
    return "Look for</b> (the starter query checks these)<b>:", after


def hypothesis_card(h, registry):
    pr = h.get("priority", "medium")
    cov_label, cov_color = COVERAGE_LABEL.get(h.get("coverage", {}).get("status", "n/a"), COVERAGE_LABEL["n/a"])
    chips = chip(h.get("lane", ""), "#344054") + chip(f"{pr} priority", PRIORITY_COLOR.get(pr, "#475467")) \
        + chip(f"{h.get('confidence', '?')} confidence", "#475467") + chip(cov_label, cov_color)
    if h.get("is_follow_up"):
        chips += chip("follow-up", "#6941c6")
    if h.get("uncited"):
        chips += chip("⚠ no valid source cited", "#b42318")

    tables = _tables(h)
    if h.get("unknown_tables"):
        tables += " <span style='color:#b42318'>⚠ not in schema: " + e(", ".join(h["unknown_tables"])) + "</span>"
    attack = ", ".join(f"{attack_link(a['id'])} {e(a.get('name', ''))}" for a in h.get("attack", []))
    iocs = ""
    if h.get("iocs"):
        items = "".join(
            f"<li style='margin:2px 0'>{e(i['type'])}: {e(defang(i['value']) if i['type'] in DEFANG_TYPES else i['value'])}"
            + (f" ({e(i['context'])})" if i.get("context") else "")
            + (f"<br>{vt_badge(i['vt'])}" if i.get("vt") else "") + "</li>"
            for i in h["iocs"])
        iocs = ("<div style='margin-top:6px'><b>IOCs (from today's intel, defanged):</b>"
                f"<ul style='margin:4px 0 8px 18px;padding:0'>{items}</ul></div>")
    cov_note = h.get("coverage", {}).get("note")
    notes = h.get("_grounding", [])
    grounding = (f"<div style='margin-top:6px;font-size:12px;color:#667085'>Grounding check: {len(notes)} "
                 f"item(s) removed or flagged. " + e("; ".join(notes[:4])) + "</div>") if notes else ""
    look_label, after_query = card_lists(h)
    card_notes = "".join(f"{_AMBER}⚠ {e(n[:1].upper() + n[1:])}.</div>" for n in h.get("card_notes") or [])

    return f"""
<div style="border:1px solid #d0d5dd;border-radius:10px;padding:14px 16px;margin:14px 0">
  <div style="font-size:18px;font-weight:600;margin-bottom:6px">#{e(h.get('rank'))} · {e(h.get('title'))}</div>
  <div>{chips}</div>
  <p style="margin:8px 0;font-size:15px"><b>Hypothesis:</b> {e(h.get('hypothesis'))}</p>
  {card_notes}
  <p style="margin:6px 0"><b>Why today:</b> {e(h.get('why_today'))}</p>
  <p style="margin:6px 0"><b>ATT&amp;CK:</b> {attack or '-'}</p>
  <p style="margin:6px 0"><b>Tables:</b> {tables or '-'}</p>
  <div><b>{look_label}</b>{_list(h.get('look_for'))}</div>
  {query_block(h.get('starter_query'))}
  {review_block(h.get('review'))}
  {after_query}
  <div><b>Likely false positives:</b>{_list(h.get('false_positives'))}</div>
  {iocs}
  {f"<p style='margin:6px 0'><b>Your detections:</b> {e(cov_note)}</p>" if cov_note else ""}
  <div style="margin-top:6px;font-size:13px"><b>Sources:</b><br>{_sources(h.get('source_ids', []), registry) or '-'}</div>
  {grounding}
</div>"""


def health_table(results, extra):
    rows = "".join(
        f"<tr><td style='padding:2px 10px 2px 0'>{'✅' if r.ok else '❌'} {e(r.name)}</td>"
        f"<td style='padding:2px 0;color:#475467'>{e(r.note if r.ok else r.error)}"
        f"{(' (' + e(r.error) + ')') if r.ok and r.error else ''}</td></tr>"
        for r in results.values())
    return (f"<table style='font-size:12px;border-collapse:collapse'>{rows}</table>"
            f"<p style='font-size:12px;color:#667085'>{e(extra)}</p>")


def fallback_signals(results, registry):
    """LLM failed: still give the analyst the day's raw top signals."""
    parts = []
    rss = results.get("Research RSS")
    if rss and rss.ok and rss.items:
        ids = [k for k, v in registry.items() if v["kind"] == "research"][:8]
        parts.append("<b>Top research articles</b><br>" + _sources(ids, registry))
    kev = [k for k, v in registry.items() if v["kind"] == "kev"]
    if kev:
        parts.append("<b>New CISA KEV entries</b><br>" + _sources(kev, registry))
    tf = results.get("ThreatFox")
    if tf and tf.ok and tf.items:
        parts.append("<b>ThreatFox volume</b>" + _list([f"{f['family']}: {f['count']} IOCs" for f in tf.items[:8]]))
    return "<br><br>".join(parts) or "No intel collected."


def email_html(day_label, window_label, result, registry, results, footer, error=None):
    body = [f"<div style='font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;max-width:760px;"
            f"color:#101828;font-size:14px;line-height:1.45'>",
            f"<h2 style='margin:0 0 2px'>Hunt Brief: {e(day_label)}</h2>",
            f"<div style='color:#667085;font-size:12px;margin-bottom:10px'>Intel window {e(window_label)}</div>"]
    if error:
        body.append(f"<div style='background:#fef3f2;border:1px solid #fda29b;border-radius:8px;padding:10px'>"
                    f"<b>Claude analysis failed:</b> {e(error)}<br>Raw signals are below so the morning isn't "
                    f"wasted. The run log is at <code>hunt-agent/state/agent.log</code>.</div>")
        body.append(f"<div style='margin-top:12px'>{fallback_signals(results, registry)}</div>")
    else:
        body.append(f"<p style='background:#f9fafb;border-radius:8px;padding:10px 12px;margin:0'>"
                    f"<b>Landscape:</b> {e(result.get('landscape'))}</p>")
        for h in sorted(result["hypotheses"], key=lambda h: h.get("rank", 9)):
            body.append(hypothesis_card(h, registry))
        notable = result.get("also_notable") or []
        if notable:
            body.append("<h3 style='margin:18px 0 4px'>Also notable</h3><ul style='margin:0 0 0 18px;padding:0'>")
            for n in notable:
                refs = ", ".join(f'<a href="{safe_href(registry[i]["url"])}" style="color:#1d4ed8">{e(i)}</a>'
                                 for i in n.get("source_ids", []) if i in registry)
                body.append(f"<li style='margin:3px 0'>{e(n.get('text'))}{(' (' + refs + ')') if refs else ''}</li>")
            body.append("</ul>")
    body.append("<hr style='border:none;border-top:1px solid #eaecf0;margin:18px 0 8px'>")
    body.append("<div style='font-size:12px;color:#667085'><b>Source health</b></div>")
    body.append(health_table(results, footer))
    body.append("</div>")
    return "\n".join(body)


# ---------------------------------------------------------------- Friday roll-up

def _hunt_ref(h):
    """The id comes first: the model's prose cites hunts by it ("H4 and H9 share a campaign")."""
    return (f"{h['hid']} · " if h.get("hid") else "") + f"{h.get('run_date')} #{h.get('rank')} {h.get('title')}"


def _hunt_refs(ids, by_id):
    return [_hunt_ref(by_id[i]) for i in ids or [] if i in by_id]


def _small_list(items):
    return f"<div style='font-size:12px;color:#475467'>{_list(items)}</div>" if items else ""


def readiness_block(verdict):
    """What the readiness check found (huntagent/readiness.py). A check that could not be made is
    said to be missing, never shown as a pass, and volume is named as the thing it cannot see."""
    if not verdict:
        return ""
    if not verdict.get("checked"):
        return (f"{_AMBER}Rule readiness was not checked: {e(verdict.get('why'))}. Compare the query's results "
                "with the columns a rule needs (Timestamp, ReportId, DeviceId, an entity) before you save it.</div>")
    by = {ok: [i["text"] for i in verdict["items"] if i["ok"] is ok] for ok in (False, True, None)}
    if by[False]:
        out = (f"{_RED}⚠ Not rule-ready yet. Before you save the rule, fix what the check found:"
               + "".join(f"<div style='margin-left:14px'>· {e(t)}</div>" for t in by[False]) + "</div>")
    else:
        out = (f"{_GREEN}Rule readiness: the query meets what Microsoft documents for a custom detection rule."
               "</div>")
    if by[True]:
        out += f"{_GREY}Checked: {e('; '.join(by[True]))}.</div>"
    out += "".join(f"{_GREY}Note: the query {e(t)}.</div>" for t in by[None])
    return (out + f"{_GREY}Not checked: volume. One run raises at most {readiness.ALERT_CAP} alerts, and only the "
            "tenant shows whether this query stays under that.</div>")


def rule_sheet(n):
    """The nominated detection's settings in the order of Defender's custom detection wizard, so the
    analyst can fill it field by field (readiness.fields), with the readiness check above them."""
    if not isinstance(n.get("rule"), dict):
        return ""
    rows = []
    for step, pairs in readiness.fields(n, n.get("readiness")):
        rows.append("<tr><td colspan='2' style='padding:9px 0 2px;font-size:11px;color:#1d4ed8;font-weight:600;"
                    f"letter-spacing:.04em;text-transform:uppercase'>{e(step)}</td></tr>")
        for field, value in pairs:
            if field:
                rows.append("<tr><td style='padding:2px 12px 2px 0;color:#475467;white-space:nowrap;"
                            f"vertical-align:top'>{e(field)}</td><td style='padding:2px 0'>{e(value)}</td></tr>")
            else:
                rows.append(f"<tr><td colspan='2' style='padding:2px 0'>{e(value)}</td></tr>")
    return f"""
  <div style="margin:12px 0;border:1px solid #d0d5dd;border-radius:8px;padding:10px 12px;background:#fcfcfd">
    <div><b>Rule sheet</b> <span style="font-size:12px;color:#667085">(run the query above in Advanced hunting,
      choose Create detection rule, then fill the wizard in this order)</span></div>
    {readiness_block(n.get('readiness'))}
    <table style="border-collapse:collapse;font-size:13px;width:100%">{''.join(rows)}</table>
  </div>"""


def _day(iso):
    """2027-01-08 -> Jan 08."""
    try:
        return date.fromisoformat(str(iso)).strftime("%b %d")
    except ValueError:
        return str(iso)


REPLY_WORDS = "built, dropped or later"


def reply_line(due):
    """How the analyst closes a kit (huntagent/tracker.py), and what is kept of the answer."""
    return ("When you have built it or decided against it, reply to this email with one word: "
            f"<b>built</b>, <b>dropped</b> or <b>later</b>. Only the word and the date are kept. With no reply the "
            f"kit goes stale on {e(_day(due))} and the next roll-up nominates again.")


def held_card(held, by_id):
    """A week in which the last kit is still open: say so, say how to close it, and name
    what would have been nominated without building anything for it."""
    kit_row, nxt = held.get("kit") or {}, held.get("next") or {}
    ids = ", ".join(i for i in nxt.get("source_hunt_ids") or [] if i in by_id)
    up = ""
    if nxt.get("name"):
        up = (f"<p style='margin:8px 0 0'><b>Next in line:</b> {e(nxt['name'])} "
              f"<span style='color:#475467'>({e(nxt.get('severity'))} severity"
              f"{(', from ' + e(ids)) if ids else ''})</span>. {e(nxt.get('rationale'))}</p>")
    return f"""
<div style="border:2px solid #b54708;border-radius:10px;padding:14px 16px;margin:14px 0">
  <div style="font-size:12px;color:#b54708;font-weight:600;text-transform:uppercase;letter-spacing:.04em">Still open</div>
  <div style="font-size:18px;font-weight:600;margin:2px 0 6px">{e(kit_row.get('name'))}</div>
  <p style="margin:6px 0">The kit from the roll-up of {e(_day(kit_row.get('created')))} is open:
    day {e(held.get('day'))} of {tracker.STALE_DAYS}. One kit is open at a time, so nothing new is nominated this week.
    Reply to this email with one word: <b>built</b>, <b>dropped</b> or <b>later</b> (another
    {tracker.STALE_DAYS} days). Only the word and the date are kept. With no reply it goes stale on
    {e(_day(kit_row.get('due')))}.</p>
  <p style="margin:6px 0;font-size:12px;color:#667085">Kit on the server:
    <code>hunt-agent/kits/{e(kit_row.get('id'))}/</code></p>
  {up}
</div>"""


def kits_block(kits):
    """What became of the kits so far: counts, then the latest ones."""
    if not kits or not kits.get("history"):
        return ""
    counts = " · ".join(f"{n} {state}" for state, n in (kits.get("counts") or {}).items())
    rows = [f"{k['week']} {k['name']}: {k['state']} {_day(k['state_date'])}" for k in kits["history"]]
    return (f"<h3 style='margin:18px 0 4px'>Kits so far</h3><div style='color:#475467'>{e(counts)}</div>"
            + _small_list(rows))


def nomination_card(n, by_id):
    """The detection to build next: the same query block as a daily hunt, plus
    where the logic came from and how to validate it before it becomes a rule."""
    sev = n.get("severity", "medium")
    chips = chip(f"{sev} severity", PRIORITY_COLOR.get(sev, "#475467"))
    if n.get("theme"):
        chips += chip(n["theme"], "#344054")
    if n.get("unsupported"):
        chips += chip("⚠ cites no hunt from the window", "#b42318")
    tables = " ".join(f"<code style='background:#f2f4f7;padding:1px 5px;border-radius:4px'>{e(t)}</code>"
                      for t in n.get("tables", []))
    if n.get("unknown_tables"):
        tables += " <span style='color:#b42318'>⚠ not in schema: " + e(", ".join(n["unknown_tables"])) + "</span>"
    attack = ", ".join(f"{attack_link(a['id'])} {e(a.get('name', ''))}" for a in n.get("attack", []))
    steps = ""
    if n.get("validation_steps"):
        steps = ("<div><b>Validate before promoting it to a detection rule:</b>"
                 "<ol style='margin:4px 0 8px 20px;padding:0'>"
                 + "".join(f"<li style='margin:2px 0'>{e(s)}</li>" for s in n["validation_steps"]) + "</ol></div>")
    saved = ""
    if n.get("kit"):
        saved = (f"<p style='margin:6px 0;font-size:12px;color:#667085'>Kit on the server: "
                 f"<code>hunt-agent/{e(n['kit'])}/</code> (<code>rule.kql</code> to paste, <code>sheet.md</code>, "
                 "<code>draft.kql</code> with the reasoning, and the test rows)</p>")
        if n.get("kit_due"):
            saved += f"<p style='margin:6px 0'>{reply_line(n['kit_due'])}</p>"
    elif n.get("file"):
        saved = (f"<p style='margin:6px 0;font-size:12px;color:#667085'>Draft saved on the server: "
                 f"<code>hunt-agent/{e(n['file'])}</code></p>")
    return f"""
<div style="border:2px solid #1d4ed8;border-radius:10px;padding:14px 16px;margin:14px 0">
  <div style="font-size:12px;color:#1d4ed8;font-weight:600;text-transform:uppercase;letter-spacing:.04em">Build this next</div>
  <div style="font-size:18px;font-weight:600;margin:2px 0 6px">{e(n.get('name'))}</div>
  <div>{chips}</div>
  <p style="margin:8px 0;font-size:15px"><b>Why this one:</b> {e(n.get('rationale'))}</p>
  <p style="margin:6px 0"><b>ATT&amp;CK:</b> {attack or '-'}</p>
  <p style="margin:6px 0"><b>Tables:</b> {tables or '-'}</p>
  <div><b>Merged from these hunts:</b>{_list(_hunt_refs(n.get('source_hunt_ids'), by_id)) or ' -'}</div>
  {query_block(n.get('starter_query'))}
  {review_block(n.get('review'))}
  {rule_sheet(n)}
  {f"<div><b>What this rule cannot see:</b>{_list(n['blind_spots'])}</div>" if n.get('blind_spots') else ""}
  <div><b>Likely false positives:</b>{_list(n.get('false_positives'))}</div>
  {steps}
  {saved}
</div>"""


def _theme(t, by_id):
    hunts = [by_id[i] for i in t.get("hunt_ids") or [] if i in by_id]
    label, color = COVERAGE_LABEL.get(t.get("pack_coverage"), COVERAGE_LABEL["n/a"])
    days = len({h.get("run_date") for h in hunts})
    attack = ", ".join(attack_link(a) for a in t.get("attack_ids") or [])
    return (f"<div style='margin:10px 0'><b>{e(t.get('name'))}</b> "
            f"<span style='color:#475467'>· {len(hunts)} hunts on {days} days</span> {chip(label, color)}"
            f"<div style='margin:2px 0'>{e(t.get('why_recurring'))}{(' ' + attack) if attack else ''}</div>"
            f"{_small_list([_hunt_ref(h) for h in hunts])}</div>")


def _technique_table(rows):
    if not rows:
        return ""
    cell = "padding:2px 14px 2px 0"
    body = "".join(
        f"<tr><td style='{cell}'>{attack_link(r['id'])} {e(r.get('name'))}</td>"
        f"<td style='{cell};text-align:right'>{e(r['hunts'])}</td><td style='{cell};text-align:right'>{e(r['days'])}</td>"
        + (f"<td style='{cell};color:#067647'>covered</td>" if r.get("pack")
           else f"<td style='{cell};color:#b42318'>no detection</td>") + "</tr>"
        for r in rows)
    head = "".join(f"<th style='{cell};text-align:left;color:#475467;font-weight:600'>{h}</th>"
                   for h in ("ATT&amp;CK technique", "Hunts", "Days", "Hunt Pack, by technique"))
    return (f"<table style='font-size:13px;border-collapse:collapse;margin-top:8px'><tr>{head}</tr>{body}</table>")


def rollup_html(week_label, stats, result, hunts, footer, error=None, kits=None):
    """`hunts` are the label()ed hunts of the window; `stats` is rollup.stats(); `kits` is
    {"counts", "history"} from the tracker. A `result` with `held` and no nomination is a
    week in which the last kit is still open."""
    by_id = {h["hid"]: h for h in hunts}
    lanes = " · ".join(f"{e(lane)} {n}" for lane, n in sorted(stats["lanes"].items(), key=lambda kv: -kv[1]))
    body = [f"<div style='font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;max-width:760px;"
            f"color:#101828;font-size:14px;line-height:1.45'>",
            f"<h2 style='margin:0 0 2px'>Hunt Roll-up: {e(week_label)}</h2>",
            f"<div style='color:#667085;font-size:12px;margin-bottom:10px'>{e(stats['n_hunts'])} hunts from "
            f"{e(stats['n_days'])} daily briefs, {e(stats['first'])} to {e(stats['last'])}"
            f"{(' · ' + lanes) if lanes else ''}</div>"]
    if error:
        body.append(f"<div style='background:#fef3f2;border:1px solid #fda29b;border-radius:8px;padding:10px'>"
                    f"<b>Claude analysis failed:</b> {e(error)}<br>No detection was nominated. The counts below "
                    f"come straight from the briefs and are still accurate. To try again, run "
                    f"<code>python3 run_rollup.py --force</code> on the server.</div>")
    else:
        body.append(f"<p style='background:#f9fafb;border-radius:8px;padding:10px 12px;margin:0'>"
                    f"{e(result.get('summary'))}</p>")
        body.append(nomination_card(result["nomination"], by_id) if result.get("nomination")
                    else held_card(result.get("held") or {}, by_id))
        if result.get("runners_up"):
            body.append("<div><b>Nearly made it:</b><ul style='margin:4px 0 8px 18px;padding:0'>")
            for r in result["runners_up"]:
                ids = ", ".join(i for i in r.get("hunt_ids") or [] if i in by_id)
                body.append(f"<li style='margin:3px 0'><b>{e(r.get('name'))}</b>: {e(r.get('reason'))}"
                            f"{(' (' + e(ids) + ')') if ids else ''}</li>")
            body.append("</ul></div>")
    body.append("<h3 style='margin:18px 0 4px'>What keeps recurring</h3>")
    if result and result.get("themes"):
        body += [_theme(t, by_id) for t in result["themes"]]
    body.append(_technique_table(stats["techniques"]))
    body.append("<h3 style='margin:18px 0 4px'>This week's hunts</h3>")
    week = [f"{_hunt_ref(h)} ({h.get('lane', '')})" for h in stats["this_week"]]
    body.append(_list(week) or "<p style='margin:4px 0;color:#667085'>No briefs went out this week.</p>")
    earlier = [_hunt_ref(h) for h in hunts if h not in stats["this_week"]]
    if earlier:   # every id the prose can cite resolves somewhere in the email
        body.append("<h3 style='margin:18px 0 4px'>Earlier hunts in the window</h3>" + _small_list(earlier))
    body.append(kits_block(kits))
    body.append("<hr style='border:none;border-top:1px solid #eaecf0;margin:18px 0 8px'>")
    body.append(f"<p style='font-size:12px;color:#667085'>{e(footer)}</p>")
    body.append("</div>")
    return "\n".join(body)
