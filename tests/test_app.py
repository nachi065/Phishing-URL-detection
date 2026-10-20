"""Automated checks for the web app. Run:  python -m pytest tests -q"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    import os
    os.environ["PHISHGUARD_DB"] = str(tmp_path_factory.mktemp("db") / "h.db")
    import app as app_module
    app_module.DB_PATH = Path(os.environ["PHISHGUARD_DB"])
    return app_module.app.test_client()


@pytest.mark.parametrize("page", ["/", "/models", "/history", "/about", "/api/health"])
def test_pages_load(client, page):
    assert client.get(page).status_code == 200


@pytest.mark.parametrize("url", ["https://www.google.com", "https://github.com/pallets/flask",
                                 "https://en.wikipedia.org/wiki/Phishing"])
def test_known_legit(client, url):
    r = client.post("/api/check", json={"url": url}).get_json()
    assert r["verdict"] == "legitimate"


@pytest.mark.parametrize("url", ["http://paypal.com.account-verify-secure.xyz/login",
                                 "https://microsoft-office365-signin.web.app/",
                                 "http://192.168.10.5/hdfc/netbanking/login.php"])
def test_obvious_phish(client, url):
    r = client.post("/api/check", json={"url": url}).get_json()
    assert r["verdict"] == "phishing"


@pytest.mark.parametrize("bad", ["", "   ", "hello", "not a url", "http://"])
def test_invalid_input_is_a_clean_400(client, bad):
    resp = client.post("/api/check", json={"url": bad})
    assert resp.status_code == 400
    assert resp.get_json()["error"]


def test_every_model_and_no_trusted(client):
    import app as app_module
    for m in app_module.detector.model_names:
        r = client.post("/api/check", json={"url": "https://www.google.com", "model": m,
                                            "use_trusted": False}).get_json()
        assert r["model"] == m and 0.0 <= r["phishing_probability"] <= 1.0
        assert r["decided_by"] == "model"


def test_odd_inputs_do_not_crash(client):
    for u in ["例え.jp", "https://xn--pypal-4ve.com", "HTTP://EXAMPLE.COM:8080/a?b=c#d",
              "ftp://files.example.org", "example.com/" + "a" * 3000, "http://[::1]/x",
              "http://user:pass@evil.example.com/", "0x7f000001", "https://a.b.c.d.e.f.example.co.uk"]:
        resp = client.post("/api/check", json={"url": u})
        assert resp.status_code in (200, 400), u


def test_batch(client):
    r = client.post("/api/batch", json={"urls": "https://www.google.com\nnot a url\nhttp://bit.ly/x"}).get_json()
    assert len(r["results"]) == 3 and "error" in r["results"][1]
    assert client.post("/api/batch", json={"urls": "\n".join(["a.com"] * 101)}).status_code == 400


def test_history_logged(client):
    client.post("/api/check", json={"url": "https://example.org"})
    assert b"example.org" in client.get("/history").data


def test_shortener_never_called_safe(client):
    r = client.post("/api/check", json={"url": "http://bit.ly/3xYzAbc"}).get_json()
    assert r["verdict"] in ("suspicious", "phishing")
