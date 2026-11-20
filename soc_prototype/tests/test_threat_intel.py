"""Offline tests for socguard.threat_intel (no feed is downloaded)."""

import io
import zipfile

import pytest

from socguard.threat_intel import FeedConfig, ThreatIntel, combine, parse_feed

PHISH = b"""# comment
http://login-paypal.verify-acct.xyz/signin
hxxp://evil[.]top/a/b
ftp://1.2.3.4/x
https://docs.google.com/forms/d/abc/viewform
http://login-paypal.verify-acct.xyz/signin
"""


def _zip(name, text):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, text)
    return buf.getvalue()


@pytest.fixture()
def intel(tmp_path):
    ti = ThreatIntel(db_path=tmp_path / "i.db", config_path=tmp_path / "feeds.json")
    ti.save_feeds([FeedConfig("P", "https://example.invalid/p.txt", "phishing", "lines"),
                   FeedConfig("Top", "https://example.invalid/t.zip", "popular", "rank_csv", top_n=3)])
    ti.ingest_bytes("P", PHISH)
    ti.ingest_bytes("Top", _zip("top.csv", "1,google.com\n2,cdn1.fbcdn.net\n3,wikipedia.org\n4,late.com\n"))
    return ti


def test_parse_feed_dedupes_refangs_and_skips_non_web():
    rows, skipped = parse_feed(PHISH, FeedConfig("P", "https://x", "phishing", "lines"))
    assert len(rows) == 3 and skipped == 1
    assert any(r[0] == "http://evil.top/a/b" for r in rows)


def test_popular_list_keeps_registered_domains_and_top_n(intel):
    st = {s["feed"]: s for s in intel.status()}
    assert st["Top"]["entries"] == 3           # top_n = 3, 'late.com' dropped
    assert intel.lookup("https://www.fbcdn.net/")[0]["kind"] == "popular"


def test_lookup_levels(intel):
    assert intel.lookup("http://login-paypal.verify-acct.xyz/signin")[0]["match"] == "exact_url"
    assert intel.lookup("http://login-paypal.verify-acct.xyz/other")[0]["match"] == "host"
    assert intel.lookup("http://other.verify-acct.xyz/")[0]["match"] == "domain"
    assert intel.lookup("https://unrelated.org/") == []


def test_combine_policy(intel):
    u = "http://login-paypal.verify-acct.xyz/signin"
    assert combine(0.1, 0.5, intel.lookup(u), u)["verdict"] == "phishing"          # feed wins
    u = "http://login-paypal.verify-acct.xyz/new"
    assert combine(0.1, 0.5, intel.lookup(u), u)["source"] == "feed"               # same host
    u = "https://docs.google.com/forms/d/other/viewform"                             # shared platform
    assert combine(0.1, 0.5, intel.lookup(u), u)["verdict"] == "benign"
    u = "https://www.google.com/"
    assert combine(0.9, 0.5, intel.lookup(u), u)["verdict"] == "review"            # popular + ML high
    u = "http://other.verify-acct.xyz/"
    out = combine(0.2, 0.5, intel.lookup(u), u)
    assert out["verdict"] == "benign" and "listed" in out["reason"]                  # domain: note only


def test_disabled_feed_is_ignored(intel):
    feeds = intel.feeds()
    feeds[0].enabled = False
    intel.save_feeds(feeds)
    assert intel.lookup("http://login-paypal.verify-acct.xyz/signin") == []


def test_refresh_failure_keeps_previous_copy(intel):
    r = intel.refresh("P", timeout=0.5)          # example.invalid never resolves
    assert r["ok"] == 0 and r["entries"] == 3 and r["error"]
    assert intel.lookup("http://evil.top/a/b")


def test_settings_validation(intel):
    with pytest.raises(ValueError):
        intel.save_feeds([FeedConfig("A", "file:///etc/passwd")])
    with pytest.raises(ValueError):
        intel.save_feeds([FeedConfig("A", "https://a"), FeedConfig("A", "https://b")])


def test_csv_column_format(tmp_path):
    ti = ThreatIntel(db_path=tmp_path / "c.db", config_path=tmp_path / "c.json")
    ti.save_feeds([FeedConfig("Stats", "https://x.invalid/s.csv", "phishing", "csv", column="url"),
                   FeedConfig("Maj", "https://x.invalid/m.csv", "popular", "csv", column="Domain")])
    ti.ingest_bytes("Stats", b'# comment line\n"date","score","url"\n"2026-11-20","7","http://bad.xyz/login"\n')
    ti.ingest_bytes("Maj", b"GlobalRank,TldRank,Domain\n1,1,google.com\n2,2,wikipedia.org\n")
    assert ti.lookup("http://bad.xyz/login")[0]["match"] == "exact_url"
    assert ti.lookup("https://www.wikipedia.org/")[0]["kind"] == "popular"
    with pytest.raises(ValueError):
        ti.save_feeds([FeedConfig("X", "https://x.invalid/x.csv", "phishing", "csv")])
