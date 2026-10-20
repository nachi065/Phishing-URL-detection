"""Loads the saved models once and classifies URLs."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from .features import (HOST_FEATURES, RISKY_TLDS, brand_hits, host_features, indicators,
                       is_hosting_platform, is_shortener, keyword_hits, parse_url)
from .lists import BRANDS
from .trusted import TrustedDomains

# Probability bands used for the verdict shown to the user.
SAFE_BELOW = 0.35
PHISHING_FROM = 0.65

FEATURE_LABELS = {
    "host_length": "Host name length",
    "sld_length": "Domain name length",
    "subdomain_length": "Sub-domain length",
    "subdomain_levels": "Number of sub-domain levels",
    "suffix_length": "Domain ending length",
    "suffix_levels": "Levels in domain ending (e.g. co.uk)",
    "dots_in_host": "Dots in host",
    "hyphens_in_host": "Hyphens in host",
    "hyphens_in_sld": "Hyphens in domain name",
    "digits_in_host": "Digits in host",
    "digit_ratio_host": "Share of digits in host",
    "is_ip": "Host is an IP address",
    "has_punycode": "Punycode (xn--) in host",
    "host_entropy": "Randomness (entropy) of host",
    "sld_entropy": "Randomness (entropy) of domain name",
    "sld_vowel_ratio": "Vowel ratio of domain name",
    "sld_max_consonant_run": "Longest consonant run in domain name",
    "host_max_digit_run": "Longest digit run in host",
    "keywords_in_host": "Lure words in host",
    "brand_in_subdomain": "Brand name in sub-domain",
    "brand_inside_sld": "Brand name mixed into domain",
    "is_shortener": "Link shortener",
    "is_hosting_platform": "Free hosting platform",
    "risky_tld": "High-risk domain ending",
}


def feature_label(name: str) -> str:
    if name in FEATURE_LABELS:
        return FEATURE_LABELS[name]
    if name == "tld_other":
        return "Uncommon domain ending"
    if name.startswith("tld_"):
        return f"Domain ends in .{name[4:]}"
    return name


def load_model(path: Path):
    """XGBoost is stored in its own portable JSON format; the others with joblib."""
    if path.suffix == ".json":
        import xgboost as xgb

        model = xgb.XGBClassifier()
        model.load_model(path)
        model.set_params(n_jobs=1)
        return model
    return joblib.load(path)


class Detector:
    def __init__(self, model_dir: str | Path):
        model_dir = Path(model_dir)
        self.meta = json.loads((model_dir / "meta.json").read_text(encoding="utf-8"))
        self.models = {}
        self.load_errors = {}
        for name, info in self.meta["models"].items():
            try:
                self.models[name] = load_model(model_dir / info["file"])
            except Exception as e:  # keep the app usable if one model file is unreadable
                self.load_errors[name] = f"{type(e).__name__}: {e}"
                print(f"WARNING: could not load the {info['label']} model ({e}). "
                      "The app will run without it; run 'python train.py' to rebuild it.", flush=True)
        if not self.models:
            raise RuntimeError("No model could be loaded. Run 'python train.py' to rebuild the models.")
        self.default_model = self.meta["best_model"]
        if self.default_model not in self.models:
            self.default_model = max(self.models, key=lambda k: self.meta["models"][k]["f1"])
        self.trusted = TrustedDomains.load(model_dir / "trusted_domains.txt")
        assert self.meta["features"] == HOST_FEATURES, "Feature list changed; re-run train.py"
        # Warm-up so the first real request is as fast as the rest.
        for name in self.models:
            self.predict("https://example.com", model=name)

    @property
    def model_names(self):
        return list(self.models.keys())

    def predict(self, url: str, model: str | None = None, use_trusted: bool = True,
                compare: bool = False) -> dict:
        t0 = time.perf_counter()
        name = model if model in self.models else self.default_model
        p = parse_url(url)
        feats = host_features(p)
        X = pd.DataFrame([feats], columns=HOST_FEATURES)
        clf = self.models[name]
        prob = float(clf.predict_proba(X)[0, 1])

        trusted, trusted_reason = self.trusted.check(p)
        decided_by = "model"
        if use_trusted and trusted:
            verdict, decided_by = "legitimate", "trusted"
        elif prob >= PHISHING_FROM:
            verdict = "phishing"
        elif prob >= SAFE_BELOW:
            verdict = "suspicious"
        else:
            verdict = "legitimate"
        # A shortened link hides its destination, so it is never called safe.
        if verdict == "legitimate" and decided_by == "model" and is_shortener(p):
            verdict, decided_by = "suspicious", "rule"

        result = {
            "input": url.strip(),
            "host": p.host,
            "registered_domain": p.registered,
            "model": name,
            "model_label": self.meta["models"][name]["label"],
            "phishing_probability": prob,
            "verdict": verdict,
            "decided_by": decided_by,
            "trusted": trusted,
            "trusted_reason": trusted_reason,
            "indicators": indicators(p),
            "contributions": self._contributions(name, X),
            "anatomy": anatomy(p),
        }
        if compare:
            result["all_models"] = [
                {"model": k, "label": self.meta["models"][k]["label"],
                 "probability": float(m.predict_proba(X)[0, 1]), "f1": self.meta["models"][k]["f1"]}
                for k, m in self.models.items()
            ]
        result["elapsed_ms"] = (time.perf_counter() - t0) * 1000
        return result

    def _contributions(self, name: str, X: pd.DataFrame) -> list[dict]:
        """Top feature contributions (XGBoost only, via its built-in SHAP values)."""
        if name != "xgboost":
            return []
        import xgboost as xgb

        booster = self.models[name].get_booster()
        contrib = booster.predict(xgb.DMatrix(X), pred_contribs=True)[0][:-1]
        order = np.argsort(-np.abs(contrib))[:6]
        out = []
        for i in order:
            if abs(contrib[i]) < 0.05:
                continue
            fname = HOST_FEATURES[i]
            out.append({
                "feature": feature_label(fname),
                "value": _fmt(X.iloc[0, i], fname),
                "direction": "phishing" if contrib[i] > 0 else "legitimate",
                "strength": float(abs(contrib[i])),
            })
        return out


def anatomy(p) -> list[dict]:
    """Split the address into labelled parts for display (scheme, sub-domain, domain, path ...).

    Each part gets a tone: 'bad', 'warn', 'key' (the registered domain, the part
    that says who owns the site) or 'plain'.
    """
    raw = p.original.strip()
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*://)", raw)
    scheme = m.group(1) if m else ""
    rest = raw[len(scheme):]
    cut = min([i for i in (rest.find("/"), rest.find("?"), rest.find("#")) if i >= 0] or [len(rest)])
    authority, tail = rest[:cut], rest[cut:]
    userinfo = ""
    if "@" in authority:
        userinfo, authority = authority.rsplit("@", 1)
        userinfo += "@"
    port = ""
    pm = re.search(r"(:\d*)$", authority)
    if pm and not authority.endswith("]"):
        port, authority = pm.group(1), authority[: pm.start()]

    parts = []

    def add(text, role, label, tone="plain", note=""):
        if text:
            parts.append({"text": text, "role": role, "label": label, "tone": tone, "note": note})

    add(scheme, "scheme", "protocol", "warn" if scheme.lower() == "http://" else "plain",
        "not encrypted" if scheme.lower() == "http://" else "")
    add(userinfo, "userinfo", "hidden prefix", "bad", "browsers ignore this part")

    host = p.host
    if p.is_ip:
        add(host, "ip", "IP address", "bad", "no domain name at all")
    else:
        www = host[: len(host) - len(p.host_nowww)]
        add(www, "www", "www", "plain")
        if p.subdomain:
            sub_bad = bool(brand_hits(p.subdomain))
            add(p.subdomain + ".", "subdomain", "sub-domain", "bad" if sub_bad else "plain",
                "brand name used as decoration" if sub_bad else "chosen freely by the owner")
        note, tone = "who really owns the site", "key"
        if is_shortener(p):
            note, tone = "link shortener: destination hidden", "warn"
        elif is_hosting_platform(p):
            note, tone = "free hosting: anyone can publish here", "warn"
        elif p.suffix.rsplit(".", 1)[-1] in RISKY_TLDS:
            note, tone = "cheap, high-risk ending", "warn"
        elif p.sld not in BRANDS and [b for b in brand_hits(p.sld) if b != p.sld]:
            note, tone = "brand name mixed into a different domain", "warn"
        add(p.registered, "domain", "registered domain", tone, note)
    add(port, "port", "port", "warn", "unusual port")
    lure = bool(keyword_hits(tail) or brand_hits(tail))
    add(tail, "path", "path", "warn" if lure else "plain",
        "contains lure words" if lure else "page on the site")
    return parts


BINARY_FEATURES = {"is_ip", "has_punycode", "brand_in_subdomain", "brand_inside_sld", "is_shortener",
                   "is_hosting_platform", "risky_tld"}


def _fmt(v, name=""):
    v = float(v)
    if name in BINARY_FEATURES or name.startswith("tld_"):
        return "yes" if v else "no"
    return str(int(v)) if v.is_integer() else f"{v:.2f}"
