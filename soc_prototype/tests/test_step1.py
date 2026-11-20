"""Offline tests for sanitizer.py, features.py and data_pipeline.py.

Run from the soc_prototype folder:  python -m pytest -q
No test touches the network.
"""

import pandas as pd
import pytest

from socguard import data_pipeline as dp
from socguard.features import (HOST_SCOPE_FEATURES, LEXICAL_FEATURES, HostLookup,
                               extract_features, extract_features_df, feature_names,
                               parse_url, risk_factors, shannon_entropy)
from socguard.sanitizer import (UnsafeInputError, defang, pivot_links, refang,
                                root_domain_of, sanitize_url)


# ------------------------------------------------------------ sanitizer
def test_sanitizer_strips_tracking_secrets_userinfo_fragment():
    s = sanitize_url("https://bob:pw@login.example.co.uk/reset/bob@corp.com"
                     "?utm_source=x&fbclid=y&token=abc&lang=en#bob@corp.com")
    assert "utm_source" not in s.safe_url and "fbclid" not in s.safe_url
    assert "token=REDACTED" in s.safe_url and "lang=en" in s.safe_url
    assert "bob" not in s.safe_url and "pw" not in s.safe_url and "#" not in s.safe_url
    assert s.root_domain == "example.co.uk"
    assert s.removed_userinfo and s.removed_fragment and s.redacted_path_segments == 1


def test_sanitizer_redacts_secret_looking_values_under_any_name():
    s = sanitize_url("https://a.com/?x=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln&y=hello")
    assert "x=REDACTED" in s.safe_url and "y=hello" in s.safe_url


def test_defang_roundtrip_and_pivots_use_root_domain_only():
    assert defang("https://evil.com/a") == "hxxps://evil[.]com/a"
    assert refang("hxxps://evil[.]com/a") == "https://evil.com/a"
    links = pivot_links(root_domain_of("login.paypal.com.evil.xyz"))
    assert all("evil.xyz" in v or "checkphish" in v for v in links.values())
    with pytest.raises(UnsafeInputError):
        pivot_links("evil.xyz/path?token=1")


def test_sanitizer_rejects_empty_and_huge_input():
    with pytest.raises(UnsafeInputError):
        sanitize_url("   ")
    with pytest.raises(UnsafeInputError):
        sanitize_url("http://a.com/" + "a" * 9000)


# ------------------------------------------------------------- features
def test_feature_counts_and_order():
    assert len(LEXICAL_FEATURES) >= 25
    f = extract_features("http://paypal.com.verify-account.xyz:8080/a//b/login.php?x=1&y=%20")
    assert list(f) == feature_names("full")
    assert f["brand_impersonation"] == 1 and f["risky_tld"] == 1
    assert f["nonstandard_port"] == 1 and f["double_slash_in_path"] == 1
    assert f["count_ampersand"] == 1 and f["count_percent"] == 1
    assert f["subdomain_count"] == 2   # 'paypal.com' labels before verify-account.xyz


@pytest.mark.parametrize("url,flag", [
    ("http://192.168.1.10/login", "has_ipv4"),
    ("http://3232235777/", "has_ipv4"),
    ("http://[2001:db8::1]/", "has_ipv6"),
    ("https://bit.ly/abc", "is_shortener"),
    ("https://xn--pypal-4ve.com/", "has_punycode"),
    ("https://x.web.app/", "is_hosting_platform"),
    ("https://user@evil.com/", "has_userinfo"),
])
def test_structural_flags(url, flag):
    assert extract_features(url)[flag] == 1


def test_brand_on_own_domain_is_not_impersonation():
    assert extract_features("https://www.paypal.com/signin")["brand_impersonation"] == 0
    assert extract_features("https://secure-paypal-login.com/")["brand_impersonation"] == 1


def test_host_scope_ignores_scheme_www_and_path():
    a = extract_features("https://www.example.com/a/b?c=1", scope="host")
    b = extract_features("http://example.com", scope="host")
    assert a == b and list(a) == HOST_SCOPE_FEATURES


def test_entropy_values():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)


def test_risk_factors_and_dataframe():
    assert risk_factors("https://www.wikipedia.org/") == []
    kinds = {r["feature"] for r in risk_factors("http://192.168.0.1/paypal/login")}
    assert {"has_ipv4", "brand_impersonation"} <= kinds
    df = extract_features_df(["a.com", "http://b.org/x"])
    assert df.shape == (2, len(LEXICAL_FEATURES))


def test_host_lookup_disabled_is_offline_and_unknown(tmp_path):
    hl = HostLookup(cache_path=tmp_path / "c.json", enabled=False)
    f = extract_features("https://example.com", host_lookup=hl)
    assert f["domain_age_days"] == -1 and f["dns_a_record"] == -1 and f["dns_mx_record"] == -1


# -------------------------------------------------------- data pipeline
@pytest.fixture(scope="module")
def sample():
    df, rep = dp.clean_dataset(dp.generate_synthetic(1500, seed=7))
    return df, rep


def test_synthetic_is_reproducible():
    a, b = dp.generate_synthetic(300, seed=1), dp.generate_synthetic(300, seed=1)
    pd.testing.assert_frame_equal(a, b)
    assert set(a["label"]) == {0, 1}


def test_cleaning_drops_conflicts_and_duplicates():
    raw = pd.DataFrame({
        "url": ["https://a.com/x", "HTTPS://A.COM/x", "https://b.com/", "https://b.com",
                "hxxps://c[.]com/", "", "http://"],
        "label": [1, 1, 1, 0, 0, 0, 1], "source": "t"})
    df, rep = dp.clean_dataset(raw)
    assert rep.dropped_label_conflicts == 2          # b.com with both labels
    assert rep.dropped_exact_duplicates == 1         # a.com/x twice
    assert rep.dropped_unparseable == 1              # 'http://' has no host
    assert set(df["url_norm"]) == {"https://a.com/x", "https://c.com/"}


def test_group_key_uses_private_suffixes():
    assert dp.group_key("https://alice.github.io/x") == "alice.github.io"
    assert dp.group_key("https://a.b.example.co.uk/") == "example.co.uk"
    assert dp.group_key("http://10.0.0.1/") == "10.0.0.1"


def test_grouped_split_has_no_leakage(sample):
    df, _ = sample
    train, test = dp.group_train_test_split(df, test_size=0.2, seed=3)
    audit = dp.leakage_audit(train, test)
    assert audit["shared_groups"] == 0 and audit["shared_urls"] == 0
    assert 0.1 < len(test) / len(df) < 0.3
    assert abs(audit["train_phishing_share"] - audit["test_phishing_share"]) < 0.05


def test_grouped_cv_folds_have_no_leakage(sample):
    df, _ = sample
    for tr, va in dp.grouped_cv(5).split(df, df["label"], groups=df["group"]):
        assert not set(df["group"].iloc[tr]) & set(df["group"].iloc[va])


def test_smote_runs_only_inside_training_folds(sample):
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import cross_validate

    df, _ = sample
    X = extract_features_df(df["url"])
    pipe = dp.make_model_pipeline(LogisticRegression(max_iter=500), balance="smote")
    res = cross_validate(pipe, X, df["label"], groups=df["group"], cv=dp.grouped_cv(3),
                         scoring="recall")
    assert len(res["test_score"]) == 3
    # imblearn's Pipeline must not resample at prediction time:
    pipe.fit(X, df["label"])
    assert len(pipe.predict(X)) == len(X)


def test_external_validation_drops_seen_domains(sample):
    df, _ = sample
    ext = df.head(50)[["url", "label", "source"]]
    kept, info = dp.prepare_external_validation(ext, df)
    assert info["dropped_overlapping_with_train"] == 50 and len(kept) == 0


def test_shortcut_audit_flags_bare_homepage_bias():
    df = pd.DataFrame({"url": ["https://www.a.com", "https://www.b.com",
                               "http://x.xyz/login/a.php", "http://y.top/p/q"],
                       "label": [0, 0, 1, 1]})
    rep = dp.shortcut_audit(df)
    assert {"https", "www", "has_path"} <= set(rep["flagged_shortcuts"])


def test_loaders(tmp_path):
    (tmp_path / "op.txt").write_text("# comment\nhttp://evil.xyz/a\n\nhttp://bad.top/\n")
    (tmp_path / "tr.csv").write_text("1,google.com\n2,example.org\n3,wikipedia.org\n")
    (tmp_path / "ph.csv").write_text("URL,label,other\nhttps://www.ok.com,1,5\nhttp://bad.xyz/,0,6\n")
    assert len(dp.load_openphish(tmp_path / "op.txt")) == 2
    tr = dp.load_tranco(tmp_path / "tr.csv", top_n=2)
    assert list(tr["url"]) == ["https://google.com/", "https://example.org/"]
    ph = dp.load_phiusiil(tmp_path / "ph.csv")
    assert list(ph["label"]) == [0, 1]       # inverted to 1 = phishing


def test_build_dataset_sample_mode(tmp_path):
    rep = dp.build_dataset(sample=True, n_sample=800, out_dir=tmp_path)
    assert rep["leakage_audit"]["shared_groups"] == 0
    for name in ["train.csv", "test.csv", "data_report.json"]:
        assert (tmp_path / name).exists()
    assert parse_url(pd.read_csv(tmp_path / "train.csv")["url"][0]).host


def test_host_scope_keeps_www_only_domain():
    from socguard.features import to_host_scope

    assert to_host_scope("http://www.org/x") == "www.org"
    assert to_host_scope("https://www.Login.example.com/a") == "login.example.com"
