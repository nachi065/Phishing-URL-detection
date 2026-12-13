"""Domain-age verdict rule, RDAP-only lookup cache, legitimate sub-domain hosts
and tenant grouping. Fully offline: the RDAP call is replaced by a stub."""

import pandas as pd

from socguard import browser_api as ba
from socguard import data_pipeline as dp
from socguard.features import HostLookup
from socguard.threat_intel import ESTABLISHED_DOMAIN_DAYS, combine


def test_old_domain_turns_ml_phishing_into_review():
    r = combine(0.9, 0.5, [], "https://crm.example-company.com/", domain_age_days=4000)
    assert r["verdict"] == "review" and r["source"] == "ml+age"
    assert "registered" in r["reason"]


def test_young_or_unknown_age_keeps_phishing():
    for age in (None, -1, 0, 30, ESTABLISHED_DOMAIN_DAYS - 1):
        r = combine(0.9, 0.5, [], "https://login-verify.example.com/", domain_age_days=age)
        assert r["verdict"] == "phishing" and r["source"] == "ml", age


def test_age_never_changes_benign_or_feed_verdicts():
    assert combine(0.1, 0.5, [], "https://a.example.com/", domain_age_days=9000)["verdict"] == "benign"
    exact = [{"feed": "f", "kind": "phishing", "match": "exact_url"}]
    assert combine(0.9, 0.5, exact, "https://a.example.com/x", domain_age_days=9000)["verdict"] == "phishing"


def test_age_not_trusted_on_shared_platforms():
    r = combine(0.9, 0.5, [], "https://evil-login.netlify.app/", domain_age_days=4000)
    assert r["verdict"] == "phishing"


class StubLookup(HostLookup):
    def __init__(self, path, answers):
        super().__init__(cache_path=path)
        self.answers, self.calls = answers, []

    def _domain_age(self, d):
        self.calls.append(d)
        return self.answers.get(d, -1)


def test_domain_age_is_cached_and_deduplicated(tmp_path):
    lk = StubLookup(tmp_path / "c.json", {"example.com": 5000})
    ages = lk.domain_ages(["example.com", "EXAMPLE.com", "unknown.test"])
    assert ages == {"example.com": 5000, "unknown.test": -1}
    assert sorted(lk.calls) == ["example.com", "unknown.test"]
    lk2 = StubLookup(tmp_path / "c.json", {})
    assert lk2.domain_age("example.com") == 5000 and lk2.calls == []   # from the file cache


def test_domain_ages_caps_batch_size(tmp_path):
    lk = StubLookup(tmp_path / "c.json", {})
    ages = lk.domain_ages([f"d{i}.com" for i in range(10)], max_domains=3)
    assert len(lk.calls) == 3 and len(ages) == 10


def test_disabled_lookup_makes_no_call(tmp_path):
    lk = StubLookup(tmp_path / "c.json", {"example.com": 5000})
    lk.enabled = False
    assert lk.domain_age("example.com") == -1 and lk.calls == []


def test_browser_checker_uses_domain_age(tmp_path):
    class FakeBundle:
        threshold, scope, schema = 0.5, "host", {"model_name": "Fake"}

        def predict_proba(self, urls):
            return [0.95]

    lk = StubLookup(tmp_path / "c.json", {"example-company.com": 3000})
    c = ba.Checker(FakeBundle(), None, tmp_path / "a.db", tmp_path / "b.json", age_lookup=lk)
    assert c.check("https://vendor.example-company.com/")["verdict"] == "review"
    c.cfg.domain_age_check = False
    c._cache.clear()
    assert c.check("https://vendor.example-company.com/")["verdict"] == "phishing"


def test_legit_subdomain_hosts_filters(tmp_path):
    rows = ["1,www.alpha.com", "2,mail.alpha.com", "3,crm.alpha.com", "4,api.alpha.com",
            "5,docs.alpha.com", "6,beta.org", "7,shop.evil.com", "8,me.github.io",
            "9,10.0.0.1", "10,x.bit.ly", "11,portal.gamma.co.uk"]
    f = tmp_path / "top.csv"
    f.write_text("\n".join(rows) + "\n")
    df = dp.load_legit_subdomain_hosts(f, max_per_domain=3, limit=None, exclude_groups={"evil.com"})
    hosts = sorted(df["url"])
    assert hosts == ["https://api.alpha.com/", "https://crm.alpha.com/", "https://mail.alpha.com/",
                     "https://portal.gamma.co.uk/"]
    assert set(df["label"]) == {0}


def test_group_key_splits_hosting_tenants():
    assert dp.group_key("https://shop-a.weeblysite.com/x") == "shop-a.weeblysite.com"
    assert dp.group_key("https://shop-a.weeblysite.com/") != dp.group_key("https://shop-b.weeblysite.com/")
    assert dp.group_key("https://crm.teamexample.com/") == "teamexample.com"
