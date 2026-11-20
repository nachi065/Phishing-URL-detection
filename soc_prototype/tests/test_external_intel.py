"""External reputation services: parsers, privacy defaults and the check flow (no network)."""

from socguard import external_intel as ei


def make(tmp_path, **changes):
    store = ei.ExternalIntel(tmp_path / "ext.json", tmp_path / "cache.json")
    for name, fields in changes.items():
        p = next(x for x in store.providers() if x.name == name)
        for k, v in fields.items():
            setattr(p, k, v)
        store.save_one(p)
    return store


def test_all_off_by_default(tmp_path):
    store = make(tmp_path)
    assert store.enabled() == [] and store.ready() == []
    assert store.check("https://a.example/x", "a.example") == []
    assert {p.name for p in store.providers()} == set(ei.SETUP)


def test_parsers():
    assert ei.parse_virustotal(200, {"data": {"attributes": {"last_analysis_stats":
                                                             {"malicious": 5, "harmless": 60}}}})[0] == "malicious"
    assert ei.parse_virustotal(200, {"data": {"attributes": {"last_analysis_stats":
                                                             {"malicious": 1, "harmless": 60}}}})[0] == "suspicious"
    assert ei.parse_virustotal(404, {})[0] == "unknown"
    assert ei.parse_safebrowsing(200, {})[0] == "clean"
    assert ei.parse_safebrowsing(200, {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]})[0] == "malicious"
    assert ei.parse_urlhaus(200, {"query_status": "no_results"})[0] == "clean"
    assert ei.parse_urlhaus(200, {"query_status": "ok", "urls": [{"url_status": "online"}]})[0] == "malicious"
    assert ei.parse_abuseipdb(200, {"data": {"abuseConfidenceScore": 90}})[0] == "malicious"
    assert ei.parse_abuseipdb(200, {"data": {"abuseConfidenceScore": 0}})[0] == "clean"
    assert ei.parse_phishtank(200, {"results": {"in_database": True, "valid": True}})[0] == "malicious"
    assert ei.parse_virustotal(401, {"error": {"message": "bad key"}})[0] == "error"


def test_enabled_without_key_is_not_ready(tmp_path):
    store = make(tmp_path, VirusTotal={"enabled": True})
    assert store.enabled() and not store.ready()


def test_env_key_counts(tmp_path, monkeypatch):
    store = make(tmp_path, VirusTotal={"enabled": True})
    monkeypatch.setenv("SOCLITE_VIRUSTOTAL_KEY", "k")
    assert [p.name for p in store.ready()] == ["VirusTotal"]


def test_sends_domain_by_default_and_caches(tmp_path):
    store = make(tmp_path, VirusTotal={"enabled": True, "api_key": "k"})
    calls = []

    def http(method, url, **kw):
        calls.append((url, kw["headers"]))
        return 200, {"data": {"attributes": {"last_analysis_stats": {"harmless": 70}}}}

    r = store.check("https://login.evil.example/p?q=REDACTED", "evil.example", http=http)
    assert r[0].status == "clean" and r[0].sent == "domain"
    assert calls[0][0].endswith("/domains/evil.example") and calls[0][1]["x-apikey"] == "k"
    r2 = store.check("https://login.evil.example/p?q=REDACTED", "evil.example", http=http)
    assert r2[0].cached and len(calls) == 1


def test_errors_never_raise(tmp_path):
    store = make(tmp_path, VirusTotal={"enabled": True, "api_key": "k"})

    def boom(*a, **k):
        raise TimeoutError("slow")

    r = store.check("https://a.example/", "a.example", http=boom)
    assert r[0].status == "error" and "TimeoutError" in r[0].summary
    assert ei.summarise(r)["hit"] is False


def test_abuseipdb_only_for_ip_hosts(tmp_path):
    store = make(tmp_path, AbuseIPDB={"enabled": True, "api_key": "k"})
    assert store.check("https://a.example/", "a.example", http=lambda *a, **k: (500, {}))[0].status == "skipped"


def test_connection_test_uses_harmless_target(tmp_path):
    store = make(tmp_path, VirusTotal={"enabled": True, "api_key": "k"})
    seen = []
    r = store.test("VirusTotal", http=lambda m, u, **k: (seen.append(u), (404, {}))[1])
    assert r.status == "unknown" and seen[0].endswith("/domains/example.com")


def test_summarise_counts():
    rs = [ei.CheckResult("A", "malicious", ""), ei.CheckResult("B", "clean", ""), ei.CheckResult("C", "skipped", "")]
    sm = ei.summarise(rs)
    assert sm["checked"] == 2 and sm["hit"] and sm["hits"] == ["A"]
