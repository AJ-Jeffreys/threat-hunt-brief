"""A source that stalls costs the brief that source, never the run.

On 2026-12-30 a run sat in collection until the wrapper killed it at 45 minutes. Two things can
do that, and both are played here by a local server: a Retry-After of an hour, and an answer that
trickles in, so that no single read ever times out."""
import logging
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from huntagent import config, render
from huntagent import sources as s

NOW = datetime(2026, 12, 30, 15, 0, tzinfo=timezone.utc)
SINCE = NOW - timedelta(hours=24)
FEED = b"""<rss version="2.0"><channel><item><title>Unwrapping Retail Peak Season Cyber Threats</title>
<link>http://127.0.0.1/a</link><pubDate>Wed, 30 Dec 2026 12:00:00 GMT</pubDate></item></channel></rss>"""


@pytest.fixture
def server():
    over = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        hits = {}

        def log_message(self, *args):
            pass

        def _send(self, status, body=b"", **headers):
            self.send_response(status)
            for k, v in {"Content-Length": str(len(body)), **headers}.items():
                self.send_header(k.replace("_", "-"), v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.split("?")[0]
            n = self.hits[path] = self.hits.get(path, 0) + 1
            if path == "/trickle":
                self.send_response(200)
                self.send_header("Content-Length", "1000000")
                self.end_headers()
                try:
                    while not over.wait(0.05):
                        self.wfile.write(b"x")
                        self.wfile.flush()
                except OSError:
                    pass
            elif path == "/wait-always" or (path == "/wait-once" and n == 1):
                self._send(429, Retry_After="3600")
            else:
                self._send(200, FEED)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    over.set()
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(s, "RETRY_AFTER_MAX_S", 0.05)
    monkeypatch.setattr(s, "FEED_LIMIT_S", 0.5)
    monkeypatch.setattr(s, "ARTICLES_LIMIT_S", 0.5)
    monkeypatch.setattr(s, "SOURCE_LIMIT_S", 1)


@pytest.fixture
def clock():
    """Fails a test that took as long as a hang would."""
    t0 = time.monotonic()
    yield
    assert time.monotonic() - t0 < 10


def test_a_retry_after_of_an_hour_is_capped_and_the_retry_still_happens(server, quick, clock):
    assert s.get_capped(s.build_session(), f"{server}/wait-once").content == FEED


def test_a_server_that_only_ever_says_wait_is_given_up_on(server, quick, clock):
    with pytest.raises(requests.HTTPError, match="429"):
        s.get_capped(s.build_session(), f"{server}/wait-always")


def test_a_short_retry_after_is_obeyed_as_given():
    class Response:
        headers = {"Retry-After": "7"}
    retry = s.build_session().get_adapter("https://x.test").max_retries
    assert retry.get_retry_after(Response()) == 7
    Response.headers = {"Retry-After": "3600"}
    assert retry.new().get_retry_after(Response()) == s.RETRY_AFTER_MAX_S      # the cap survives a retry
    Response.headers = {}
    assert retry.get_retry_after(Response()) is None


def test_a_feed_that_trickles_costs_only_itself(server, quick, clock):
    feeds = [{"name": "Slow", "url": f"{server}/trickle"}, {"name": "Good", "url": f"{server}/feed"}]
    r = s.fetch_rss(feeds, SINCE, s.build_session())
    assert r.ok and [a["feed"] for a in r.items] == ["Good"]
    assert r.error == "Slow: stalled" and "1/2 feeds" in r.note


def test_an_article_that_trickles_goes_in_as_its_summary(server, quick, clock):
    art = {"title": "ClickFix lures deliver a stealer via mshta", "summary": "s", "categories": [], "feed": "F",
           "kind": "research", "weight": 3, "published": NOW, "content": "", "link": f"{server}/trickle",
           "feed_url": f"{server}/feed"}
    assert [a["fulltext"] for a in s.enrich_articles([art], s.build_session())] == [""]


def test_a_source_that_trickles_is_reported_and_the_others_arrive(server, quick, clock, monkeypatch, caplog):
    for name in ("fetch_threatfox", "fetch_urlhaus", "fetch_bazaar", "fetch_kev"):
        monkeypatch.setattr(s, name, lambda *a, name=name: s.SourceResult(name, True, note="fine"))
    monkeypatch.setattr(s, "OTX_PULSES", f"{server}/trickle")
    with caplog.at_level(logging.INFO, logger="sources"):
        got = s.collect_all({"OTX_API_KEY": "k"}, SINCE, NOW, [{"name": "Good", "url": f"{server}/feed"}])
    assert list(got) == ["OTX", "ThreatFox", "URLhaus", "MalwareBazaar", "CISA KEV", "Research RSS"]
    assert not got["OTX"].ok and all(r.ok for name, r in got.items() if name != "OTX")
    assert len(got["Research RSS"].items) == 1
    row = next(x for x in render.health_table(got, "").split("<tr>") if "OTX" in x)      # the email says so
    assert "❌" in row and "stalled: not finished within 1 s" in row
    lines = [r.getMessage() for r in caplog.records]
    assert sum(" finished in " in x for x in lines) == 5 and not any(x.startswith("OTX finished") for x in lines)
    assert "OTX: stalled: not finished within 1 s; going on without it" in lines


def test_a_stuck_thread_does_not_keep_the_process_alive():
    code = ("import time; from huntagent import sources as s; "
            "print(s.run_limited({'a': lambda: time.sleep(60), 'b': lambda: 2}, 0.3)['b'])")
    p = subprocess.run([sys.executable, "-c", code], cwd=config.ROOT, capture_output=True, text=True, timeout=30)
    assert p.returncode == 0 and p.stdout.strip() == "(2, None)"


def test_run_limited_keeps_order_hands_back_errors_and_starts_nothing_late():
    started = []

    def slow():
        started.append(1)
        time.sleep(0.4)
    got = s.run_limited({"bad": lambda: 1 / 0, "good": lambda: 1}, 5)
    assert list(got) == ["bad", "good"] and isinstance(got["bad"][1], ZeroDivisionError) and got["good"] == (1, None)
    got = s.run_limited({n: slow for n in range(3)}, 0.1, workers=1)
    assert all(isinstance(e, TimeoutError) for _, e in got.values())
    time.sleep(0.6)
    assert len(started) == 1
    assert s.run_limited({}, 1) == {}
