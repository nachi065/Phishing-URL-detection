"""Local check service for the browser extension (no browser, no network)."""


import pytest

from socguard import browser_api as ba


class FakeBundle:
    threshold = 0.5
    scope = "host"
    schema = {"model_name": "Fake"}

    def __init__(self, p):
        self.p = p

    def predict_proba(self, urls):
        return [self.p]


def checker(tmp_path, p, **cfg):
    c = ba.Checker(FakeBundle(p), None, tmp_path / "audit.db", tmp_path / "browser_api.json")
    for k, v in cfg.items():
        setattr(c.cfg, k, v)
    return c


def test_token_created_and_kept(tmp_path):
    c1 = ba.load_config(tmp_path / "b.json")
    assert len(c1.token) > 20 and ba.load_config(tmp_path / "b.json").token == c1.token


def test_decide_policy():
    cfg = ba.BrowserConfig()
    assert ba.decide({"verdict": "phishing", "source": "feed"}, 0.1, cfg) == (True, "block")
    assert ba.decide({"verdict": "phishing", "source": "ml"}, 0.95, cfg) == (True, "block")
    assert ba.decide({"verdict": "phishing", "source": "ml"}, 0.6, cfg) == (False, "caution")
    assert ba.decide({"verdict": "benign", "source": "ml"}, 0.1, cfg) == (False, "none")
    cfg.warn_on_review = True
    assert ba.decide({"verdict": "review", "source": "ml+feed"}, 0.8, cfg) == (True, "caution")


def test_check_skips_local_and_non_web(tmp_path):
    c = checker(tmp_path, 0.99)
    for u in ("chrome://settings", "http://192.168.1.1/login", "http://localhost:8501/", "file:///C:/x.html"):
        assert c.check(u)["checked"] is False


def test_check_warns_and_logs_only_flagged(tmp_path):
    from socguard.audit import all_scans

    hi = checker(tmp_path, 0.97)
    r = hi.check("http://paypal.com.secure-login.xyz/verify?email=a@b.com")
    assert r["warn"] and r["level"] == "block" and "a@b.com" not in r["safe_url"]
    assert hi.check("http://paypal.com.secure-login.xyz/verify?email=a@b.com")["cached"]
    lo = checker(tmp_path, 0.02)
    assert lo.check("https://www.wikipedia.org/")["warn"] is False
    log = all_scans(tmp_path / "audit.db")
    assert list(log["mode"]) == ["browser"] and log.loc[0, "verdict"] == "phishing"


def test_trusted_domain_and_reload(tmp_path):
    c = checker(tmp_path, 0.99)
    cfg = ba.load_config(tmp_path / "browser_api.json")
    cfg.trusted_domains = ["example.com"]
    ba.save_config(tmp_path / "browser_api.json", cfg)
    c._mtime = -1  # force reload regardless of file-system time resolution
    assert c.check("https://login.example.com/")["trusted"]


def test_handoff_is_one_time_and_validated():
    hid = ba.create_handoff("https://login.example.com/a?x=1")
    assert ba.take_handoff(hid) == "https://login.example.com/a?x=1"
    assert ba.take_handoff(hid) is None and ba.take_handoff("nope") is None
    with pytest.raises(ValueError):
        ba.create_handoff("javascript:alert(1)")
