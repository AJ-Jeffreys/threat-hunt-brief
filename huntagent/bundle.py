"""Turn collector output into one compact, citable text bundle for Claude.

Every item gets a stable short ID (R3, O2, TF1, K4, ...). Claude must cite
those IDs; the grounding gate checks the citations exist, and the email turns
them back into links via `registry`.
"""

from dataclasses import dataclass, field

DEFAULT_BUDGET = 160_000   # chars of bundle (~40k tokens)
# A normal day has 5-25 pulses and 7-15 articles, so these only bind on a
# catch-up window after an outage (up to 14 days of intel).
MAX_OTX = 40               # newest pulses kept
MAX_ARTICLES = 40          # top-ranked articles kept


@dataclass
class Bundle:
    text: str
    registry: dict = field(default_factory=dict)   # id -> {"label", "url", "kind"}
    stats: dict = field(default_factory=dict)


def _fmt_list(xs):
    return ", ".join(str(x) for x in xs if x) or "-"


def _research_block(i, a, with_fulltext):
    pub = a["published"].strftime("%Y-%m-%d") if a.get("published") else "?"
    lines = [f"[R{i}] {a['title']}", f"  source: {a['feed']} | published {pub} | {a['link']}"]
    if a.get("summary"):
        lines.append(f"  summary: {a['summary']}")
    if with_fulltext and a.get("fulltext"):
        lines.append("  full text (truncated):")
        lines.extend("    " + ln for ln in a["fulltext"].splitlines() if ln.strip())
    return "\n".join(lines)


def _cut(shown, total, what):
    return f"; {what} {shown} of {total} shown" if shown < total else ""


def build(results, budget=DEFAULT_BUDGET, max_otx=MAX_OTX, max_articles=MAX_ARTICLES):
    """results: {source_name: SourceResult}. Returns Bundle."""
    reg = {}
    sections = []

    # ---- Research articles (the tradecraft) -------------------------------
    research = results.get("Research RSS")
    all_arts = research.items if research and research.ok else []
    arts = all_arts[:max_articles]           # already ranked best-first by select_articles
    blocks = []
    for i, a in enumerate(arts, 1):
        reg[f"R{i}"] = {"label": f"{a['feed']}: {a['title']}", "url": a["link"], "kind": "research"}
        blocks.append((i, a))

    # ---- OTX pulses ---------------------------------------------------------
    otx = results.get("OTX")
    otx_lines = []
    all_pulses = otx.items if otx and otx.ok else []
    pulses = sorted(all_pulses, key=lambda p: p.get("modified") or "", reverse=True)[:max_otx]
    for i, p in enumerate(pulses, 1):
        pid = f"O{i}"
        reg[pid] = {"label": f"OTX pulse: {p['name']}",
                    "url": f"https://otx.alienvault.com/pulse/{p['id']}", "kind": "otx"}
        otx_lines.append("\n".join([
            f"[{pid}] {p['name']}  (author {p['author']}, modified {p['modified'][:10]})",
            f"  adversary: {p['adversary'] or '-'} | malware: {_fmt_list(p['malware_families'])} | "
            f"ATT&CK: {_fmt_list(p['attack_ids'])}",
            f"  tags: {_fmt_list(p['tags'])} | industries: {_fmt_list(p['industries'])}",
            f"  description: {p['description'] or '-'}",
            f"  indicator counts: {p['indicator_counts']}",
            "  sample indicators: " + "; ".join(f"{s['type']}={s['value']}" for s in p["indicator_samples"]),
        ]))

    # ---- ThreatFox ------------------------------------------------------------
    tf = results.get("ThreatFox")
    tf_lines = []
    for i, f in enumerate(tf.items if tf and tf.ok else [], 1):
        fid = f"TF{i}"
        reg[fid] = {"label": f"ThreatFox: {f['family']}",
                    "url": "https://threatfox.abuse.ch/browse/", "kind": "threatfox"}
        tf_lines.append(
            f"[{fid}] {f['family']}: {f['count']} IOCs {f['ioc_types']} | threat: {_fmt_list(f['threat_types'])} "
            f"| tags: {_fmt_list(f['tags'])} | samples: "
            + "; ".join(f"{s['type']}={s['value']}" for s in f["samples"]))

    # ---- URLhaus / MalwareBazaar ---------------------------------------------
    misc_lines = []
    uh = results.get("URLhaus")
    if uh and uh.ok and uh.items:
        u = uh.items[0]
        reg["UH1"] = {"label": "URLhaus recent URLs", "url": "https://urlhaus.abuse.ch/browse/", "kind": "urlhaus"}
        total = f"{u['total']}+ (API cap hit; true volume higher)" if u["capped"] else str(u["total"])
        misc_lines.append(
            f"[UH1] URLhaus: {total} malware URLs in window ({u['online']} still online) | threats {u['threats']} "
            f"| top tags {u['top_tags']}\n  Windows-relevant samples (IoT/Linux excluded): "
            + ("; ".join(f"{s['url']} {s['tags']}" for s in u["samples"]) or "none"))
    mb = results.get("MalwareBazaar")
    if mb and mb.ok and mb.items:
        m = mb.items[0]
        reg["MB1"] = {"label": "MalwareBazaar recent samples", "url": "https://bazaar.abuse.ch/browse/", "kind": "bazaar"}
        misc_lines.append(
            f"[MB1] MalwareBazaar: last {m['total']} samples | signatures {m['signatures']} | file types {m['file_types']} "
            f"| tags {m['top_tags']}\n  Windows-relevant samples: "
            + ("; ".join(f"{s['signature'] or 'unknown'} {s['file_type']} {s['file_name']} sha256={s['sha256']}"
                         for s in m["samples"]) or "none"))

    # ---- KEV --------------------------------------------------------------------
    kev = results.get("CISA KEV")
    kev_lines = []
    for i, k in enumerate(kev.items if kev and kev.ok else [], 1):
        kid = f"K{i}"
        reg[kid] = {"label": f"CISA KEV {k['cve']} ({k['vendor']} {k['product']})",
                    "url": f"https://nvd.nist.gov/vuln/detail/{k['cve']}", "kind": "kev"}
        epss = f"EPSS {k['epss']} (p{int(k['epss_pct'] * 100)})" if "epss" in k else "EPSS n/a"
        kev_lines.append(f"[{kid}] {k['cve']} {k['vendor']} {k['product']} — {k['name']} | added {k['date_added']} "
                         f"| ransomware use: {k['ransomware']} | {epss}\n  {k['description']}")

    # ---- Assemble under budget -------------------------------------------------
    # Render each article both ways once; the budget loop only re-joins strings.
    full_blk = {i: _research_block(i, a, True) for i, a in blocks}
    short_blk = {i: _research_block(i, a, False) for i, a in blocks}

    def assemble(n_full):
        parts = []
        if blocks:
            parts.append("## RESEARCH ARTICLES (threat-research blogs; highest-relevance first"
                         + _cut(len(arts), len(all_arts), "top") + ")\n"
                         + "\n\n".join(full_blk[i] if i <= n_full else short_blk[i] for i, _ in blocks))
        if otx_lines:
            parts.append("## OTX PULSES (AlienVault OTX, subscribed" + _cut(len(pulses), len(all_pulses), "newest")
                         + ")\n" + "\n\n".join(otx_lines))
        if kev_lines:
            parts.append("## CISA KNOWN EXPLOITED VULNERABILITIES (newly added)\n" + "\n".join(kev_lines))
        if tf_lines:
            parts.append("## THREATFOX IOC VOLUME BY MALWARE FAMILY\n" + "\n".join(tf_lines))
        if misc_lines:
            parts.append("## OTHER ABUSE.CH SIGNAL\n" + "\n".join(misc_lines))
        return "\n\n".join(parts)

    # n_full = rank cutoff: articles ranked <= n_full carry their full text.
    # Over budget -> pull the cutoff up from the lowest-ranked article first.
    n_full = max((i for i, a in blocks if a.get("fulltext")), default=0)
    text = assemble(n_full)
    while len(text) > budget and n_full > 0:
        n_full -= 1
        text = assemble(n_full)
    if len(text) > budget:   # still over: summaries alone are too big — hard trim, but say so
        text = text[:budget] + "\n[bundle truncated at budget]"
    with_full = sum(1 for i, a in blocks if i <= n_full and a.get("fulltext"))
    stats = {"chars": len(text), "articles": len(blocks), "fulltext_articles": with_full,
             "otx": len(otx_lines), "kev": len(kev_lines), "threatfox_families": len(tf_lines)}
    return Bundle(text=text, registry=reg, stats=stats)
