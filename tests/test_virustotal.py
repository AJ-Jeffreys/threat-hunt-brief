import base64
from datetime import datetime, timezone

import pytest

from huntagent import state
from huntagent import virustotal as vt

NOW = datetime(2026, 10, 29, 14, 0, tzinfo=timezone.utc)
SHA = "a" * 64


# ---- classification: what gets looked up, under which VT object type

@pytest.mark.parametrize("ioc,expected", [
    ({"type": "domain", "value": "relay.bobdthjau.com:8041"}, ("domain", "relay.bobdthjau.com")),
    ({"type": "domain", "value": "Evil-CDN[.]net"}, ("domain", "evil-cdn.net")),
    ({"type": "ipv4", "value": "203.0.113.77:443"}, ("ip", "203.0.113.77")),
    ({"type": "url", "value": "hxxps://evil[.]test/A.hta"}, ("url", "https://evil.test/A.hta")),  # path case kept
    ({"type": "sha256", "value": SHA.upper()}, ("file", SHA)),
    ({"type": "md5", "value": "b" * 32}, ("file", "b" * 32)),
    ({"type": "cve", "value": "CVE-2026-1"}, None),
    ({"type": "other", "value": "eD0cuSign_Installer.msi"}, None),
    ({"type": "domain", "value": "10.0.0.5"}, ("ip", "10.0.0.5")),          # mislabeled IP still works
])
def test_classify(ioc, expected):
    assert vt.classify(ioc) == expected


def test_url_id_is_unpadded_base64url():
    u = "https://evil.test/A.hta?x=1"
    assert vt.url_id(u) == base64.urlsafe_b64encode(u.encode()).decode().rstrip("=")


# ---- report parsing

FILE_REPORT = {"data": {"attributes": {
    "last_analysis_stats": {"malicious": 45, "suspicious": 2, "undetected": 20, "harmless": 0, "timeout": 1},
    "reputation": -12, "first_submission_date": 1761091200, "last_analysis_date": 1761609600,
    "popular_threat_classification": {"suggested_threat_label": "trojan.lumma/stealer"},
    "type_description": "Win32 EXE", "meaningful_name": "setup.exe", "tags": ["peexe", "signed"]}}}
IP_REPORT = {"data": {"attributes": {
    "last_analysis_stats": {"malicious": 0, "suspicious": 0, "undetected": 30, "harmless": 60},
    "as_owner": "Example Hosting", "country": "NL", "reputation": 0}}}
DOMAIN_REPORT = {"data": {"attributes": {
    "last_analysis_stats": {"malicious": 3, "suspicious": 1, "undetected": 50, "harmless": 40},
    "creation_date": 1761436800, "registrar": "NameCheap, Inc.", "categories": {"Forcepoint": "phishing"}}}}


def test_summarize_file():
    s = vt.summarize("file", FILE_REPORT)
    assert (s["malicious"], s["total"]) == (45, 67)   # timeouts excluded from the denominator
    assert s["label"] == "trojan.lumma/stealer" and s["first_seen"] == "2025-10-22"
    assert "Win32 EXE" in s["detail"]


def test_summarize_ip_and_domain():
    ip = vt.summarize("ip", IP_REPORT)
    assert ip["malicious"] == 0 and "Example Hosting" in ip["detail"] and "NL" in ip["detail"]
    dom = vt.summarize("domain", DOMAIN_REPORT)
    assert dom["first_seen"] == "2025-10-26" and dom["first_seen_label"] == "registered"
    assert "NameCheap" in dom["detail"] and "phishing" in dom["detail"]


# ---- enrichment orchestration

class FakeResp:
    def __init__(self, status, payload=None):
        self.status_code, self._p = status, payload or {}

    def json(self):
        return self._p


class FakeHTTP:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def get(self, url, headers=None, timeout=None):
        self.calls.append(url)
        for frag, resp in self.routes.items():
            if frag in url:
                return resp
        return FakeResp(404)


class Clock:
    def __init__(self):
        self.t, self.sleeps = 0.0, []

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(round(s, 2))
        self.t += s


def hyps():
    return [
        {"rank": 1, "iocs": [{"type": "sha256", "value": SHA}, {"type": "domain", "value": "evil-cdn.net"}]},
        {"rank": 2, "iocs": [{"type": "domain", "value": "evil-cdn[.]net"},          # dup of #1, defanged
                             {"type": "ipv4", "value": "203.0.113.77"}]},
        {"rank": 3, "iocs": [{"type": "cve", "value": "CVE-2026-1"}]},
    ]


def run(tmp_path, routes, **kw):
    con = state.connect(tmp_path / "t.db")
    http, clk, hs = FakeHTTP(routes), Clock(), hyps()
    kw.setdefault("con", con)
    stats = vt.enrich(hs, "k", http=http, rpm=4, sleep=clk.sleep, clock=clk.now, now=NOW, **kw)
    return hs, stats, http, clk, kw["con"]


def test_enrich_dedupes_rate_limits_and_attaches(tmp_path):
    routes = {"/files/": FakeResp(200, FILE_REPORT), "/domains/": FakeResp(200, DOMAIN_REPORT),
              "/ip_addresses/": FakeResp(200, IP_REPORT)}
    hs, stats, http, clk, _ = run(tmp_path, routes)
    assert len(http.calls) == 3                       # sha, domain (deduped), ip — CVE skipped
    assert clk.sleeps == [15.0, 15.0]                 # 4/min = 15s spacing between network calls
    assert hs[0]["iocs"][0]["vt"]["summary"]["malicious"] == 45
    assert hs[1]["iocs"][0]["vt"]["summary"]["malicious"] == 3       # dup gets the same verdict
    assert hs[0]["iocs"][0]["vt"]["link"] == f"https://www.virustotal.com/gui/file/{SHA}"
    assert "vt" not in hs[2]["iocs"][0]
    assert stats["looked_up"] == 3 and stats["cached"] == 0


def test_never_submits(tmp_path):
    # enrichment must only GET reports; FakeHTTP has no post() so any submit would raise
    run(tmp_path, {"/files/": FakeResp(200, FILE_REPORT)})


def test_cache_hit_costs_no_request_and_no_sleep(tmp_path):
    routes = {"/files/": FakeResp(200, FILE_REPORT), "/domains/": FakeResp(200, DOMAIN_REPORT),
              "/ip_addresses/": FakeResp(200, IP_REPORT)}
    _, _, _, _, con = run(tmp_path, routes)
    hs, stats, http, clk, _ = run(tmp_path, routes, con=con)
    assert http.calls == [] and clk.sleeps == [] and stats["cached"] == 3
    assert hs[0]["iocs"][0]["vt"]["cached"] is True


def test_not_found_is_a_result(tmp_path):
    hs, stats, *_ = run(tmp_path, {})
    assert hs[0]["iocs"][0]["vt"]["status"] == "not_found" and stats["not_found"] == 3


def test_quota_429_stops_and_marks_rest_skipped(tmp_path):
    hs, stats, http, *_ = run(tmp_path, {"/files/": FakeResp(429)})
    assert len(http.calls) == 1
    assert hs[0]["iocs"][0]["vt"]["status"] == "skipped"
    assert hs[1]["iocs"][1]["vt"]["status"] == "skipped"
    assert "quota" in stats["error"]


def test_cap_limits_network_lookups(tmp_path):
    hs, stats, http, *_ = run(tmp_path, {}, cap=2)
    assert len(http.calls) == 2
    assert hs[1]["iocs"][1]["vt"]["status"] == "skipped" and stats["skipped"] == 1
