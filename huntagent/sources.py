"""Threat-intel collectors.

Each collector returns a SourceResult and never raises: a failed feed becomes
ok=False with the error text, shows in the email's source-health footer, and
the run carries on with whatever else came back.

Fetch wrappers are thin; the parse/summarize/select functions take plain
decoded data so tests drive them with fixtures.

HTTP: one shared requests.Session (connection reuse) with retry/backoff on
429/5xx, split connect/read timeouts, and a byte cap on untrusted pages.
Collectors run in parallel, as do RSS feeds and article fetches.

A read timeout only bounds the gap between two reads, so a server that trickles
its answer never trips it. Every collector, feed and batch of articles therefore
also has an overall time limit (run_limited), and a Retry-After is obeyed for
RETRY_AFTER_MAX_S at most: a source that stalls costs the brief that source.
"""

import html
import logging
import queue
import re
import threading
import time
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .config import USER_AGENT

log = logging.getLogger("sources")
TIMEOUT = (10, 30)              # (connect, read) seconds; read = the longest silence, not the whole answer
RETRY_AFTER_MAX_S = 20          # the longest a server's Retry-After is obeyed, per retry
FEED_LIMIT_S = 60               # one RSS feed, retries included; below SOURCE_LIMIT_S so a stalled feed costs only itself
ARTICLES_LIMIT_S = 60           # all full-text fetches together: what is missing goes in as its summary
SOURCE_LIMIT_S = 120            # one collector, start to finish (a normal collection takes under 10 s in all)
MAX_PAGE_BYTES = 5 * 1024 * 1024    # one article page
MAX_FEED_BYTES = 20 * 1024 * 1024   # whole feeds (Elastic embeds every post in full: ~8.4 MB)
HEADERS = {"User-Agent": USER_AGENT}

OTX_PULSES = "https://otx.alienvault.com/api/v1/pulses/subscribed"
THREATFOX = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_RECENT = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
URLHAUS_CAP = 1000              # the recent endpoint never returns more than this
BAZAAR = "https://mb-api.abuse.ch/api/v1/"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"


@dataclass
class SourceResult:
    name: str
    ok: bool
    items: list = field(default_factory=list)
    error: str = ""
    note: str = ""     # one-line summary for the health footer, e.g. "11 pulses"
    partial: str = ""  # set when the source covered less than the window (also appended to note)


class _Retry(Retry):
    """urllib3 sleeps for as long as a Retry-After says, an hour if the server asks for one."""

    def get_retry_after(self, response):
        wait = super().get_retry_after(response)
        return min(wait, RETRY_AFTER_MAX_S) if wait else wait


def build_session():
    """Shared session. POST is retried too: every abuse.ch POST here is a read query."""
    retry = _Retry(total=3, connect=3, read=2, status=3, backoff_factor=1.5,
                   status_forcelist=(429, 500, 502, 503, 504), allowed_methods=None,
                   respect_retry_after_header=True, raise_on_status=False)
    sess = requests.Session()
    adapter = HTTPAdapter(max_retries=retry, pool_connections=16, pool_maxsize=16)
    sess.mount("https://", adapter)
    sess.mount("http://", adapter)
    sess.headers.update(HEADERS)
    return sess


def get_capped(http, url, max_bytes=MAX_PAGE_BYTES):
    """GET an untrusted page, refusing bodies over max_bytes (a hostile or
    broken site can't balloon memory or the prompt). Returns the Response with
    .content populated."""
    r = http.get(url, timeout=TIMEOUT, stream=True)
    r.raise_for_status()
    buf = bytearray()
    for chunk in r.iter_content(64 * 1024):
        buf.extend(chunk)
        if len(buf) > max_bytes:
            r.close()
            raise ValueError(f"response over {max_bytes} bytes")
    r._content = bytes(buf)
    return r


def run_limited(jobs, limit_s, workers=None, on_done=None):
    """Run {key: callable} in parallel for at most `limit_s` seconds
    -> {key: (value, error)}, in the order of `jobs`. A job that has not finished
    by then gets a TimeoutError and is left behind.

    The threads are daemons for that reason: a ThreadPoolExecutor waits for every
    thread, when its block ends and again when Python exits, so one stuck read would
    still hold the run. `on_done(key, seconds, value, error)` is called as jobs finish."""
    todo, done, over = queue.SimpleQueue(), queue.SimpleQueue(), threading.Event()
    for item in jobs.items():
        todo.put(item)

    def work():
        while not over.is_set():
            try:
                key, fn = todo.get_nowait()
            except queue.Empty:
                return
            t0 = time.monotonic()
            try:
                value, error = fn(), None
            except Exception as e:  # noqa: BLE001 — handed to the caller
                value, error = None, e
            done.put((key, time.monotonic() - t0, value, error))

    deadline = time.monotonic() + limit_s
    for _ in range(min(workers or len(jobs), len(jobs))):
        threading.Thread(target=work, daemon=True).start()
    finished = {}
    while len(finished) < len(jobs):
        try:
            key, seconds, value, error = done.get(timeout=max(0, deadline - time.monotonic()))
        except queue.Empty:
            break
        finished[key] = (value, error)
        if on_done:
            on_done(key, seconds, value, error)
    over.set()
    late = TimeoutError(f"stalled: not finished within {limit_s} s")
    return {key: finished.get(key, (None, late)) for key in jobs}


def _guard(name, fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except Exception as e:  # noqa: BLE001 — one dead feed must not kill the run
        log.warning("%s failed: %s", name, e)
        return SourceResult(name, False, error=f"{type(e).__name__}: {e}"[:300])


def _parse_ts(value):
    """Best-effort timestamp -> aware UTC datetime (None if unparseable).
    Handles RFC 822 (RSS), ISO 8601 (Atom/OTX) and abuse.ch 'YYYY-MM-DD HH:MM:SS UTC'."""
    if not value:
        return None
    value = value.strip()
    try:
        d = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        d = None
    if d is None:
        v = value.replace(" UTC", "").replace("Z", "+00:00")
        try:
            d = datetime.fromisoformat(v)
        except ValueError:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc)


def clean_text(s, limit=None):
    """Strip tags/entities and collapse whitespace."""
    if not s:
        return ""
    s = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", s)
    s = re.sub(r"(?s)<[^>]+>", " ", s)
    s = html.unescape(s)
    s = re.sub(r"\s+", " ", s).strip()
    if limit and len(s) > limit:
        s = s[:limit].rsplit(" ", 1)[0] + " …"
    return s


# ---------------------------------------------------------------- OTX

def parse_otx_pulses(pulses, max_samples=6):
    out = []
    for p in pulses:
        inds = p.get("indicators") or []
        by_type = Counter(i.get("type") for i in inds)
        # behavioural indicators first: domains/urls/ips pivot in DeviceNetworkEvents/EmailUrlInfo
        order = {"domain": 0, "hostname": 0, "URL": 1, "IPv4": 2, "email": 2, "FileHash-SHA256": 3}
        samples = sorted(inds, key=lambda i: order.get(i.get("type"), 4))[:max_samples]
        out.append({
            "id": p.get("id"),
            "name": p.get("name", ""),
            "author": p.get("author_name", ""),
            "modified": p.get("modified", ""),
            "description": clean_text(p.get("description"), 900),
            "tags": (p.get("tags") or [])[:12],
            "attack_ids": [a if isinstance(a, str) else a.get("id", "") for a in (p.get("attack_ids") or [])][:15],
            "malware_families": [m if isinstance(m, str) else m.get("display_name", "") for m in (p.get("malware_families") or [])][:8],
            "adversary": p.get("adversary") or "",
            "industries": (p.get("industries") or [])[:6],
            "references": (p.get("references") or [])[:3],
            "indicator_counts": dict(by_type),
            "indicator_samples": [{"type": i.get("type"), "value": i.get("indicator")} for i in samples],
        })
    return out


def fetch_otx(key, since, http, max_pages=4):
    if not key:
        return SourceResult("OTX", False, error="OTX_API_KEY not set")
    url = OTX_PULSES
    params = {"limit": 20, "modified_since": since.strftime("%Y-%m-%dT%H:%M:%S")}
    pulses = []
    for _ in range(max_pages):
        r = http.get(url, headers={"X-OTX-API-KEY": key}, params=params, timeout=TIMEOUT)
        r.raise_for_status()
        d = r.json()
        pulses.extend(d.get("results") or [])
        url, params = d.get("next"), None
        if not url:
            break
    items = parse_otx_pulses(pulses)
    # OTX lists newest first: a `next` link left over after the page cap means older pulses were not read
    partial = f"the newest {len(items)} pulses only: older ones in the window were not fetched" if url else ""
    return SourceResult("OTX", True, items, partial=partial,
                        note=f"{len(items)} subscribed pulses" + (f" ({partial})" if partial else ""))


# ---------------------------------------------------------------- abuse.ch

def threatfox_in_window(data, since):
    """get_iocs is day-granular, so it overlaps the previous run: keep only
    IOCs first seen inside the window (unparseable timestamps are kept)."""
    out = []
    for x in data or []:
        t = _parse_ts(x.get("first_seen"))
        if since is None or t is None or t >= since:
            out.append(x)
    return out


def summarize_threatfox(data, since=None, top=15, samples=3):
    """Collapse ~1-2k raw IOCs into one row per malware family."""
    fams = {}
    for x in threatfox_in_window(data, since):
        fam = x.get("malware_printable") or "Unknown malware"
        f = fams.setdefault(fam, {"family": fam, "count": 0, "ioc_types": Counter(),
                                  "threat_types": Counter(), "tags": Counter(), "iocs": []})
        f["count"] += 1
        f["ioc_types"][x.get("ioc_type")] += 1
        f["threat_types"][x.get("threat_type")] += 1
        for t in x.get("tags") or []:
            f["tags"][t] += 1
        f["iocs"].append((x.get("ioc_type") or "", x.get("ioc") or "", x.get("confidence_level") or 0))
    rank = {"domain": 0, "url": 1, "ip:port": 2, "sha256_hash": 3}
    out = []
    for f in sorted(fams.values(), key=lambda f: -f["count"])[:top]:
        best = sorted(f["iocs"], key=lambda i: (rank.get(i[0], 4), -int(i[2] or 0)))
        out.append({
            "family": f["family"],
            "count": f["count"],
            "ioc_types": dict(f["ioc_types"]),
            "threat_types": [t for t, _ in f["threat_types"].most_common(3) if t],
            "tags": [t for t, _ in f["tags"].most_common(6)],
            "samples": [{"type": t, "value": v} for t, v, _ in best[:samples]],
        })
    return out


def fetch_threatfox(key, since, now, http):
    if not key:
        return SourceResult("ThreatFox", False, error="ABUSECH_AUTH_KEY not set")
    span = -(-int((now - since).total_seconds()) // 86400)
    days = max(1, min(7, span))          # get_iocs accepts 7 days at most
    r = http.post(THREATFOX, headers={"Auth-Key": key},
                  json={"query": "get_iocs", "days": days}, timeout=TIMEOUT)
    r.raise_for_status()
    d = r.json()
    if d.get("query_status") not in ("ok", "no_result"):
        raise RuntimeError(f"query_status={d.get('query_status')}")
    data = d.get("data") if isinstance(d.get("data"), list) else []
    n = len(threatfox_in_window(data, since))
    items = summarize_threatfox(data, since=since)
    partial = f"the last 7 days only, the API's limit, of a {span}-day window" if span > 7 else ""
    return SourceResult("ThreatFox", True, items, partial=partial,
                        note=f"{n} IOCs in window / {len(items)} families shown" + (f" ({partial})" if partial else ""))


# Linux/IoT botnet noise: real volume, but rarely a Defender-endpoint hunt.
IOT_TAGS = {"elf", "mirai", "mozi", "ua-wget", "32-bit", "64-bit", "arm", "mips", "sh", "bin", "x86", "gafgyt"}
WINDOWS_TYPES = {"exe", "dll", "msi", "ps1", "js", "vbs", "hta", "lnk", "iso", "img", "zip", "rar", "7z",
                 "cmd", "bat", "doc", "docx", "xls", "xlsx", "one", "pdf", "jar", "wsf", "html", "svg"}


def _is_iot(tags):
    return any(t.lower() in IOT_TAGS for t in tags)


def summarize_urlhaus(urls, since, per_tag=2, n_tags=5):
    urls = urls or []
    recent = [u for u in urls if (_parse_ts(u.get("date_added")) or since) >= since]
    tags = Counter(t for u in recent for t in (u.get("tags") or []))
    threats = Counter(u.get("threat") for u in recent)
    online = sum(1 for u in recent if u.get("url_status") == "online")
    # drop the IP-shaped tags URLhaus auto-adds ("62-60-226-181"): noise for hypotheses
    top_tags = [(t, n) for t, n in tags.most_common(25) if not re.fullmatch(r"[\d-]+", t)][:12]
    # samples: Windows-relevant families (untagged and IoT URLs carry no hunt signal)
    win = [u for u in recent if u.get("tags") and not _is_iot(u["tags"])]
    win_tags = Counter(t for u in win for t in u["tags"]
                       if not re.fullmatch(r"[\d-]+", t) and t.lower() not in WINDOWS_TYPES)
    samples, seen = [], set()
    for tag, _ in win_tags.most_common(n_tags):
        for u in [u for u in win if tag in u["tags"]][:per_tag]:
            if u["url"] not in seen:
                seen.add(u["url"])
                samples.append({"url": u["url"], "tags": u["tags"], "threat": u.get("threat")})
    return [{
        "total": len(recent),
        "capped": len(urls) >= URLHAUS_CAP,
        "online": online,
        "threats": dict(threats),
        "top_tags": dict(top_tags),
        "samples": samples,
    }] if recent else []


def fetch_urlhaus(key, since, http):
    if not key:
        return SourceResult("URLhaus", False, error="ABUSECH_AUTH_KEY not set")
    r = http.get(URLHAUS_RECENT, headers={"Auth-Key": key}, timeout=TIMEOUT)
    r.raise_for_status()
    d = r.json()
    if d.get("query_status") not in ("ok", "no_results"):
        raise RuntimeError(f"query_status={d.get('query_status')}")
    items = summarize_urlhaus(d.get("urls") or [], since)
    total = f"{items[0]['total']}{'+ (API cap)' if items[0]['capped'] else ''}" if items else "0"
    return SourceResult("URLhaus", True, items, note=f"{total} URLs in window")


def summarize_bazaar(samples, n=10):
    samples = samples or []
    sigs = Counter(s.get("signature") or "unsigned/unknown" for s in samples)
    types = Counter(s.get("file_type") for s in samples)
    tags = Counter(t for s in samples for t in (s.get("tags") or []))
    win = [s for s in samples if (s.get("file_type") or "").lower() in WINDOWS_TYPES]
    win.sort(key=lambda s: s.get("signature") is None)          # named families first
    return [{
        "total": len(samples),
        "signatures": dict(sigs.most_common(12)),
        "file_types": dict(types.most_common(8)),
        "top_tags": dict(tags.most_common(12)),
        "samples": [{"sha256": s.get("sha256_hash"), "file_name": s.get("file_name"),
                     "file_type": s.get("file_type"), "signature": s.get("signature"),
                     "tags": (s.get("tags") or [])[:5]} for s in win[:n]],
    }] if samples else []


def fetch_bazaar(key, http):
    if not key:
        return SourceResult("MalwareBazaar", False, error="ABUSECH_AUTH_KEY not set")
    r = http.post(BAZAAR, headers={"Auth-Key": key},
                  data={"query": "get_recent", "selector": "100"}, timeout=TIMEOUT)
    r.raise_for_status()
    d = r.json()
    if d.get("query_status") not in ("ok", "no_results"):
        raise RuntimeError(f"query_status={d.get('query_status')}")
    items = summarize_bazaar(d.get("data") or [])
    return SourceResult("MalwareBazaar", True, items, note=f"{items[0]['total'] if items else 0} recent samples")


# ---------------------------------------------------------------- CISA KEV + EPSS

def parse_kev(catalog, since):
    cutoff = since.date().isoformat()
    out = []
    for v in catalog.get("vulnerabilities", []):
        if v.get("dateAdded", "") >= cutoff:
            out.append({
                "cve": v.get("cveID"),
                "vendor": v.get("vendorProject"),
                "product": v.get("product"),
                "name": v.get("vulnerabilityName"),
                "date_added": v.get("dateAdded"),
                "ransomware": v.get("knownRansomwareCampaignUse"),
                "description": clean_text(v.get("shortDescription"), 400),
                "cwes": v.get("cwes") or [],
            })
    return out


def fetch_kev(since, http):
    r = http.get(KEV, timeout=TIMEOUT)
    r.raise_for_status()
    items = parse_kev(r.json(), since)
    if items:
        try:
            e = http.get(EPSS, params={"cve": ",".join(i["cve"] for i in items[:100])}, timeout=TIMEOUT)
            e.raise_for_status()
            scores = {row["cve"]: row for row in e.json().get("data", [])}
            for i in items:
                s = scores.get(i["cve"])
                if s:
                    i["epss"] = round(float(s["epss"]), 3)
                    i["epss_pct"] = round(float(s["percentile"]), 3)
        except Exception as ex:  # noqa: BLE001 — EPSS is enrichment only
            log.warning("EPSS enrichment failed: %s", ex)
    return SourceResult("CISA KEV", True, items, note=f"{len(items)} added in window")


# ---------------------------------------------------------------- RSS research

_NS = {"atom": "http://www.w3.org/2005/Atom",
       "content": "http://purl.org/rss/1.0/modules/content/",
       "dc": "http://purl.org/dc/elements/1.1/"}


def parse_feed(xml_bytes, feed_name, since):
    """RSS 2.0 or Atom -> [{title, link, published, summary, content, feed}] within window.
    (expat >= 2.4 refuses entity-expansion bombs, so stdlib ElementTree is safe here.)"""
    root = ET.fromstring(xml_bytes)
    out = []
    for it in root.iter("item"):
        pub = _parse_ts(it.findtext("pubDate") or it.findtext("dc:date", namespaces=_NS))
        out.append({
            "title": clean_text(it.findtext("title")),
            "link": (it.findtext("link") or "").strip(),
            "published": pub,
            "summary": clean_text(it.findtext("description"), 700),
            "content": it.findtext("content:encoded", namespaces=_NS) or "",
            "categories": [clean_text(c.text) for c in it.findall("category") if c.text][:8],
        })
    for it in root.iter("{http://www.w3.org/2005/Atom}entry"):
        link = ""
        for l in it.findall("atom:link", _NS):
            if l.get("rel", "alternate") == "alternate":
                link = l.get("href", "")
                break
        pub = _parse_ts(it.findtext("atom:published", namespaces=_NS) or it.findtext("atom:updated", namespaces=_NS))
        out.append({
            "title": clean_text(it.findtext("atom:title", namespaces=_NS)),
            "link": link,
            "published": pub,
            "summary": clean_text(it.findtext("atom:summary", namespaces=_NS), 700),
            "content": it.findtext("atom:content", namespaces=_NS) or "",
            "categories": [c.get("term", "") for c in it.findall("atom:category", _NS)][:8],
        })
    keep = []
    for a in out:
        if a["published"] is None or a["published"] < since or not a["link"]:
            continue
        a["feed"] = feed_name
        keep.append(a)
    return keep


class _ArticleText(HTMLParser):
    """Pull readable text out of an article page: paragraphs, list items,
    headings, code. Skips chrome (nav/header/footer/aside/script/style/form).
    With `scope` set ("article"/"main"), only the FIRST such element is read,
    so sidebars and the "related articles" cards below it are ignored."""
    SKIP = {"script", "style", "nav", "header", "footer", "aside", "form", "noscript", "svg", "button"}
    KEEP = {"p", "li", "h1", "h2", "h3", "h4", "pre", "code", "td", "blockquote"}

    def __init__(self, scope=None):
        super().__init__(convert_charrefs=True)
        self.scope = scope
        self.scope_depth = 0
        self.scope_done = False
        self.skip_depth = 0
        self.keep_depth = 0
        self.parts = []

    def _in_scope(self):
        return self.scope is None or (self.scope_depth > 0 and not self.scope_done)

    def handle_starttag(self, tag, attrs):
        if tag == self.scope and not self.scope_done:
            self.scope_depth += 1
        if tag in self.SKIP:
            self.skip_depth += 1
        elif tag in self.KEEP:
            self.keep_depth += 1
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag == self.scope and self.scope_depth:
            self.scope_depth -= 1
            if self.scope_depth == 0:
                self.scope_done = True
        if tag in self.SKIP and self.skip_depth:
            self.skip_depth -= 1
        elif tag in self.KEEP and self.keep_depth:
            self.keep_depth -= 1

    def handle_data(self, data):
        if self.keep_depth and not self.skip_depth and self._in_scope():
            self.parts.append(data)


_TECHNICAL = re.compile(r"[\\/=_]|\.\w")


def _extract(page, scope):
    p = _ArticleText(scope)
    p.feed(page)
    lines, seen = [], set()
    for ln in "".join(p.parts).splitlines():
        ln = re.sub(r"\s+", " ", ln).strip()
        # short lines are breadcrumbs/dates/bylines unless they look technical
        # (a command line, path, or defanged URL is often short and the most useful bit)
        if not ln or ln in seen or (len(ln.split()) < 6 and not _TECHNICAL.search(ln)):
            continue
        seen.add(ln)
        lines.append(ln)
    return "\n".join(lines)


def html_to_text(page, limit):
    low = page[:500_000].lower()
    scope = "article" if "<article" in low else "main" if "<main" in low else None
    try:
        text = _extract(page, scope)
        if scope and len(text) < 400:      # the <article> may be a teaser card: try the whole page
            whole = _extract(page, None)
            if len(whole) >= 400:
                text = whole
    except Exception:  # noqa: BLE001 — malformed HTML: fall back to regex strip
        return clean_text(page, limit)
    if len(text) > limit:
        text = text[:limit].rsplit(" ", 1)[0] + " …"
    return text


def same_site(link, feed_url):
    """Article fetches are confined to the feed's own site: links come from
    feed content, and a poisoned feed must not be able to point this server
    at internal hosts (LAN machines, localhost services, cloud metadata)."""
    try:
        a, f = urlsplit(link), urlsplit(feed_url)
    except ValueError:
        return False
    if a.scheme not in ("http", "https") or not a.hostname or not f.hostname:
        return False
    def site(host):
        return ".".join(host.lower().rstrip(".").split(".")[-2:])
    return site(a.hostname) == site(f.hostname)


def _fetch_one_feed(f, since, http):
    r = get_capped(http, f["url"], MAX_FEED_BYTES)
    arts = parse_feed(r.content, f["name"], since)
    for a in arts:
        a["weight"] = f.get("weight", 1)
        a["kind"] = f.get("kind", "research")
        a["feed_url"] = f["url"]
    return arts


def fetch_rss(feeds, since, http):
    articles, errors = [], []
    got = run_limited({i: lambda f=f: _fetch_one_feed(f, since, http) for i, f in enumerate(feeds)}, FEED_LIMIT_S)
    for f, (arts, e) in zip(feeds, got.values()):      # feed order -> deterministic output
        if e is None:
            articles.extend(arts)
        else:
            errors.append(f"{f['name']}: {'stalled' if isinstance(e, TimeoutError) else type(e).__name__}")
            log.warning("feed %s failed: %s", f["name"], e)
    # the same story syndicated by two feeds: keep the first link seen
    seen, uniq = set(), []
    for a in articles:
        k = a["link"].split("?")[0].rstrip("/")
        if k not in seen:
            seen.add(k)
            uniq.append(a)
    ok = len(errors) < len(feeds)
    note = f"{len(uniq)} articles from {len(feeds) - len(errors)}/{len(feeds)} feeds"
    return SourceResult("Research RSS", ok, uniq, error="; ".join(errors), note=note)


# The analyst's hunting lanes; a keyword hit means the article likely has Defender-huntable tradecraft.
# Each pattern counts once per article.
RELEVANCE = [
    (3, r"\b(entra|azure ad|aad|oauth|consent phishing|token theft|aitm|adversary-in-the-middle|"
        r"device code|mfa fatigue|primary refresh token|prt|conditional access|service principal)\b"),
    (3, r"\b(phish\w*|bec|business email compromise|qr code|quishing|html smuggling|"
        r"malicious attachment|teams|sharepoint|onedrive|exchange|outlook|m365|microsoft 365)\b"),
    (3, r"\b(clickfix|fakecaptcha|lolbin|lolbas|living off the land|powershell|mshta|rundll32|"
        r"regsvr32|wmic|scheduled task|lsass|credential dump\w*|kerberoast\w*|dcsync|ntlm relay)\b"),
    (2, r"\b(ransomware|infostealer|stealer|loader|initial access broker|remote monitoring|rmm|"
        r"anydesk|screenconnect|cobalt strike|sliver|edr kill\w*|byovd|vulnerable driver)\b"),
    (2, r"\b(zero-day|0-day|exploit\w*|webshell|backdoor|implant|apt\d*|nation-state|threat actor|"
        r"campaign|typhoon|blizzard|tempest|sandstorm|sleet)\b"),
    (2, r"\b(insider|exfiltrat\w*|data theft|purview|dlp|sensitive data|mass download)\b"),
    (1, r"\b(ttps?|mitre|att&ck|detection|hunt\w*|ioc|indicators of compromise|kql|sigma)\b"),
    (-2, r"\b(webinar|podcast|award|customer story|partner|announc\w+|now available|pricing)\b"),
    (-2, r"\b(prison|sentenced|arrest\w*|extradit\w*|seiz\w*|indict\w*|lawsuit|settlement|fined)\b"),
]


def keyword_score(a):
    text = f"{a['title']} {a['summary']} {' '.join(a.get('categories', []))}".lower()
    return sum(w for w, pat in RELEVANCE if re.search(pat, text))


def select_articles(articles, top_full=12, news_min_kw=2, full_min=3):
    """Drop off-topic items and rank the rest.
    - research blogs are on-topic by default: kept unless promo/legal (kw < 0)
    - news sites must earn their place: kw >= news_min_kw
    - full text only for the top `top_full` with weight + kw >= full_min"""
    kept = []
    for a in articles:
        kw = keyword_score(a)
        floor = news_min_kw if a.get("kind") == "news" else 0
        if kw < floor:
            continue
        a["score"] = a.get("weight", 1) + kw
        kept.append(a)
    kept.sort(key=lambda a: (-a["score"], -a["published"].timestamp()))
    for i, a in enumerate(kept):
        a["fulltext_eligible"] = i < top_full and a["score"] >= full_min
    return kept


def _fulltext(a, chars, http):
    if len(a.get("content") or "") > 2500:      # feed already carries the article
        body = html_to_text(a["content"], chars)
        if len(body) > 400:
            return body
    if not same_site(a["link"], a.get("feed_url", "")):
        log.info("full text skipped (off-site link): %s", a["link"])
        return ""
    try:
        return html_to_text(get_capped(http, a["link"]).text, chars)
    except Exception as e:  # noqa: BLE001 — summary-only is fine
        log.info("full text skipped for %s: %s", a["link"], e)
        return ""


def enrich_articles(articles, http, chars=6000, workers=6):
    """Select/rank, then attach full text to eligible articles in parallel."""
    arts = select_articles(articles)
    todo = [a for a in arts if a["fulltext_eligible"]]
    got = run_limited({i: lambda a=a: _fulltext(a, chars, http) for i, a in enumerate(todo)}, ARTICLES_LIMIT_S, workers)
    for a, (body, e) in zip(todo, got.values()):
        if e is not None:
            log.warning("full text skipped for %s: %s", a["link"], e)
        a["fulltext"] = body if body and len(body) > 400 else ""
    return arts


# ---------------------------------------------------------------- all at once

def collect_all(env, since, now, feeds, http=None):
    """Run every collector concurrently. Returns {source name: SourceResult}. Each is logged
    as it finishes, and one that stalls comes back as a failed source (SOURCE_LIMIT_S)."""
    http = http or build_session()
    key_tf = env.get("ABUSECH_AUTH_KEY")
    jobs = {
        "OTX": (fetch_otx, env.get("OTX_API_KEY"), since, http),
        "ThreatFox": (fetch_threatfox, key_tf, since, now, http),
        "URLhaus": (fetch_urlhaus, key_tf, since, http),
        "MalwareBazaar": (fetch_bazaar, key_tf, http),
        "CISA KEV": (fetch_kev, since, http),
        "Research RSS": (fetch_rss, feeds, since, http),
    }
    got = run_limited(
        {name: lambda name=name, fn=fn, args=args: _guard(name, fn, *args) for name, (fn, *args) in jobs.items()},
        SOURCE_LIMIT_S,
        on_done=lambda name, seconds, r, e: log.info("%s finished in %.1fs (%s)", name, seconds,
                                                     "ok" if r and r.ok else "failed"))
    results = {}
    for name, (r, e) in got.items():
        if e is not None:
            log.warning("%s: %s; going on without it", name, e)
            r = SourceResult(name, False, error=str(e)[:300])
        results[name] = r
    rss = results["Research RSS"]
    if rss.ok:
        total = len(rss.items)
        rss.items = enrich_articles(rss.items, http)
        rss.note += f", {len(rss.items)} on-topic, {sum(1 for a in rss.items if a.get('fulltext'))} with full text"
        if total and not rss.items:
            log.info("all %d articles filtered as off-topic", total)
    return results
