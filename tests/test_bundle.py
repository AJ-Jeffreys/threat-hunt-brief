from datetime import datetime, timezone

from huntagent import bundle
from huntagent.sources import SourceResult

NOW = datetime(2026, 10, 28, 14, 0, tzinfo=timezone.utc)


def arts(n, full_len=3000):
    return [{"title": f"Article {i}", "feed": "F", "link": f"https://x.test/{i}", "published": NOW,
             "summary": "s", "fulltext": "x " * (full_len // 2)} for i in range(n)]


def test_ids_and_registry():
    res = {"Research RSS": SourceResult("Research RSS", True, arts(2)),
           "CISA KEV": SourceResult("CISA KEV", True, [{"cve": "CVE-2026-1", "vendor": "V", "product": "P",
                                                         "name": "n", "date_added": "2026-10-28",
                                                         "ransomware": "Known", "description": "d"}])}
    b = bundle.build(res)
    assert set(b.registry) == {"R1", "R2", "K1"}
    assert "[R1] Article 0" in b.text and "[K1] CVE-2026-1" in b.text
    assert b.registry["K1"]["url"].endswith("CVE-2026-1")


def test_budget_drops_fulltext_lowest_rank_first():
    res = {"Research RSS": SourceResult("Research RSS", True, arts(5, 3000))}
    full = bundle.build(res, budget=10**6)
    assert full.stats["fulltext_articles"] == 5
    tight = bundle.build(res, budget=len(full.text) - 2000)
    assert 0 < tight.stats["fulltext_articles"] < 5
    # survivors are the top-ranked ones
    assert "full text" in tight.text.split("[R2]")[0]
    assert "full text" not in tight.text.split("[R5]")[1]


def test_failed_sources_are_simply_absent():
    res = {"OTX": SourceResult("OTX", False, error="boom")}
    b = bundle.build(res)
    assert b.text == "" and b.registry == {}


# --- long windows (a catch-up brief after an outage) must not overflow the prompt

def pulses(n):
    return [{"id": str(i), "name": f"Pulse-{i:02d}", "author": "a", "modified": f"2026-10-{i + 1:02d}T00:00:00",
             "description": "d", "tags": [], "attack_ids": [], "malware_families": [], "adversary": "",
             "industries": [], "indicator_counts": {}, "indicator_samples": []} for i in range(n)]


def test_long_window_keeps_newest_pulses_and_top_ranked_articles():
    res = {"OTX": SourceResult("OTX", True, pulses(25)), "Research RSS": SourceResult("Research RSS", True, arts(8))}
    b = bundle.build(res, max_otx=10, max_articles=5)
    assert b.stats["otx"] == 10 and b.stats["articles"] == 5
    assert "Pulse-24" in b.text and "Pulse-15" in b.text and "Pulse-14" not in b.text    # newest 10 by modified
    assert "Article 4" in b.text and "Article 5" not in b.text                          # rank order kept
    assert {k for k in b.registry if k.startswith("O")} == {f"O{i}" for i in range(1, 11)}
    assert "R6" not in b.registry                                                       # can't cite what it can't see
    assert "10 of 25" in b.text and "5 of 8" in b.text                                   # the model is told it's a cut


def test_caps_leave_a_normal_day_alone():
    res = {"OTX": SourceResult("OTX", True, pulses(5)), "Research RSS": SourceResult("Research RSS", True, arts(3))}
    b = bundle.build(res)
    assert b.stats["otx"] == 5 and b.stats["articles"] == 3 and " of " not in b.text
