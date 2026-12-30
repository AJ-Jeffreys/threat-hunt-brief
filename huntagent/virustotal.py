"""VirusTotal enrichment for the IOCs on the day's three hunt cards.

Free public API: 4 requests/min, 500/day. So:
  * report lookups ONLY (GET). Never submit: a URL/file submission is
    published to the VT community and would leak what we're hunting.
  * one network call per 15s, at most `cap` per run (12 ≈ 3 min, 2.4% of the
    daily quota), inside a wall-clock budget
  * SQLite cache (72h for reports, 24h for not-found): repeat IOCs cost nothing
  * never fatal: 429/auth/network trouble marks the rest 'skipped' and the
    brief goes out anyway

A VT verdict is context, not truth: 0 detections on days-old infrastructure
is normal, which is why first-seen/registered dates are shown next to it.
"""

import base64
import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone

import requests

from .config import USER_AGENT

log = logging.getLogger("virustotal")
API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"
ENDPOINT = {"file": "files", "domain": "domains", "ip": "ip_addresses", "url": "urls"}
GUI_PATH = {"file": "file", "domain": "domain", "ip": "ip-address", "url": "url"}
TTL = {"ok": timedelta(hours=72), "not_found": timedelta(hours=24)}
TIMEOUT = (10, 30)

_IPV4 = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$")
_HASH = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")


class QuotaOrAuth(RuntimeError):
    pass


def _refang(v):
    v = re.sub(r"\[\.\]|\(\.\)|\{\.\}", ".", v.strip())
    return re.sub(r"(?i)^hxxp", "http", v).replace("[:]", ":")


def classify(ioc):
    """IOC -> (vt_kind, lookup_value) or None if VT can't say anything useful."""
    t, v = ioc.get("type"), _refang(ioc.get("value") or "")
    if not v or t in ("cve", "email", "other"):
        return None
    if t == "url" or re.match(r"(?i)^https?://", v):
        return ("url", v)
    if t in ("sha256", "sha1", "md5") or _HASH.match(v.lower()):
        return ("file", v.lower()) if _HASH.match(v.lower()) else None
    host = v.split("/")[0].lower()
    host = re.sub(r":\d+$", "", host).rstrip(".")
    if _IPV4.match(host):
        return ("ip", host)
    if t == "domain" and "." in host:
        return ("domain", host)
    return None


def url_id(url):
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _date(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).date().isoformat() if ts else None


def summarize(kind, payload):
    a = (payload.get("data") or {}).get("attributes") or {}
    st = a.get("last_analysis_stats") or {}
    total = sum(v for k, v in st.items() if k in ("malicious", "suspicious", "undetected", "harmless"))
    detail, first, first_label = [], None, "first seen"
    if kind == "file":
        first = _date(a.get("first_submission_date"))
        detail = [a.get("type_description"), a.get("meaningful_name")]
    elif kind == "url":
        first = _date(a.get("first_submission_date"))
        detail = [f"final URL {a['last_final_url']}" if a.get("last_final_url") not in (None, a.get("url")) else None]
    elif kind == "domain":
        first, first_label = _date(a.get("creation_date")), "registered"
        cats = sorted(set((a.get("categories") or {}).values()))[:3]
        detail = [a.get("registrar"), ", ".join(cats) if cats else None]
    elif kind == "ip":
        detail = [a.get("as_owner"), a.get("country")]
    return {
        "malicious": st.get("malicious", 0),
        "suspicious": st.get("suspicious", 0),
        "total": total,
        "reputation": a.get("reputation"),
        "label": ((a.get("popular_threat_classification") or {}).get("suggested_threat_label")),
        "first_seen": first,
        "first_seen_label": first_label,
        "last_analysis": _date(a.get("last_analysis_date")),
        "detail": " · ".join(d for d in detail if d),
        "tags": (a.get("tags") or [])[:5],
    }


def lookup(http, key, kind, value):
    """GET the report. Returns ('ok', summary) or ('not_found', None).
    Raises QuotaOrAuth on 401/403/429 (stop for the day), RuntimeError otherwise."""
    obj = url_id(value) if kind == "url" else value
    r = http.get(f"{API}/{ENDPOINT[kind]}/{obj}", headers={"x-apikey": key, "User-Agent": USER_AGENT},
                 timeout=TIMEOUT)
    if r.status_code == 200:
        return "ok", summarize(kind, r.json())
    if r.status_code == 404:
        return "not_found", None
    if r.status_code in (401, 403, 429):
        raise QuotaOrAuth(f"HTTP {r.status_code} ({'quota exhausted' if r.status_code == 429 else 'auth'})")
    raise RuntimeError(f"HTTP {r.status_code}")


def _cache_get(con, k, now):
    row = con.execute("SELECT fetched_at, status, summary FROM vt_cache WHERE ioc_key=?", (k,)).fetchone()
    if not row:
        return None
    if now - datetime.fromisoformat(row["fetched_at"]) > TTL.get(row["status"], timedelta(0)):
        return None
    return row["status"], json.loads(row["summary"]) if row["summary"] else None


def _cache_put(con, k, now, status, summary):
    con.execute("INSERT OR REPLACE INTO vt_cache (ioc_key, fetched_at, status, summary) VALUES (?,?,?,?)",
                (k, now.isoformat(), status, json.dumps(summary) if summary else None))
    con.commit()


def enrich(hypotheses, key, con, http=None, rpm=4, cap=12, budget_s=240,
           sleep=time.sleep, clock=time.monotonic, now=None):
    """Attach ioc['vt'] = {status, summary, link, cached} in place, in rank
    order. Returns stats for the email footer."""
    http = http or requests.Session()
    now = now or datetime.now(timezone.utc)
    interval = 60.0 / rpm
    stats = {"looked_up": 0, "cached": 0, "not_found": 0, "skipped": 0, "error": None}
    seen = {}                     # lookup key -> vt dict (dedupe across cards)
    started, last_call, stopped = clock(), None, False

    for h in sorted(hypotheses, key=lambda h: h.get("rank", 9)):
        for ioc in h.get("iocs") or []:
            c = classify(ioc)
            if not c:
                continue
            kind, value = c
            k = f"{kind}:{value}"
            if k in seen:
                ioc["vt"] = seen[k]
                continue
            link = f"{GUI}/{GUI_PATH[kind]}/{url_id(value) if kind == 'url' else value}"

            hit = _cache_get(con, k, now)
            if hit:
                status, summary = hit
                stats["cached"] += 1
                stats["not_found"] += status == "not_found"
                seen[k] = ioc["vt"] = {"status": status, "summary": summary, "link": link, "cached": True}
                continue

            if stopped or stats["looked_up"] >= cap or clock() - started > budget_s:
                stats["skipped"] += 1
                seen[k] = ioc["vt"] = {"status": "skipped", "summary": None, "link": link, "cached": False}
                continue

            if last_call is not None:
                wait = last_call + interval - clock()
                if wait > 0:
                    sleep(wait)
            last_call = clock()
            try:
                status, summary = lookup(http, key, kind, value)
                stats["looked_up"] += 1
                stats["not_found"] += status == "not_found"
                _cache_put(con, k, now, status, summary)
            except QuotaOrAuth as e:
                stopped, status, summary = True, "skipped", None
                stats["error"] = str(e)
                stats["skipped"] += 1
                log.warning("VirusTotal stopped: %s", e)
            except Exception as e:  # noqa: BLE001 — one bad lookup isn't worth stopping for
                status, summary = "error", None
                stats["error"] = f"{type(e).__name__}: {e}"[:200]
                log.warning("VirusTotal lookup %s failed: %s", k, e)
            seen[k] = ioc["vt"] = {"status": status, "summary": summary, "link": link, "cached": False}
    return stats
