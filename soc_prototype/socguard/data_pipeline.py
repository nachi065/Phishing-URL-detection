"""Dataset pipeline with anti-leakage controls (DCA3202 "Validity and Reliability").

What this module does
---------------------
1. Loads three kinds of source (all from local files, no live crawling):
   * OpenPhish community feed: plain text, one phishing URL per line.
   * Tranco top-sites list: CSV "rank,domain" without a header (the Cisco
     Umbrella top-1m list has the same layout and can be used instead).
   * UCI PhiUSIIL Phishing URL dataset: CSV with "URL" and "label" columns,
     where label 1 = legitimate and 0 = phishing. It is converted to this
     project's convention below.
   * Legitimate sub-domain hosts from a top-sites list (Cisco Umbrella top-1m
     holds full host names such as mail.example.com). Added with
     --legit-hosts to correct a bias of PhiUSIIL, whose legitimate URLs are
     almost all bare www.<domain> home pages: without them a model learns
     "any sub-domain = phishing" (see load_legit_subdomain_hosts).
   * A synthetic generator ("sample mode") so the whole pipeline can be run and
     tested offline before the real feeds are downloaded. Synthetic results
     prove the code works; they must NOT be reported as research findings.
2. Cleans the data (invalid URLs, exact duplicates, contradictory labels) and
   reports every row it removes, so the numbers in the report are traceable.
3. Splits train/test by *domain group* and checks that no group leaks.
4. Builds model pipelines in which scaling and SMOTE run inside each
   training fold only.

Label convention used everywhere in this project: 1 = phishing (the positive
class, because recall on phishing is the priority metric), 0 = legitimate.

Validity and reliability controls (cite these in Research Methodology, item 7)
-----------------------------------------------------------------------------
* Internal validity, leakage: phishing kits are deployed many times on the same
  domain with different paths. If some of those URLs are in training and
  others in testing, the model is tested on "almost seen" data and scores are
  inflated. A domain-grouped split (StratifiedGroupKFold) keeps every URL of a
  domain on one side. `leakage_audit()` proves the overlap is zero.
* Internal validity, resampling: SMOTE creates synthetic minority samples by
  interpolating between neighbours. If it runs before the split, synthetic
  points derived from test rows end up in training. Here SMOTE sits inside an
  imblearn Pipeline, which applies it only when fitting, i.e. only to the
  training part of each fold.
* Construct validity, dataset shortcuts: `shortcut_audit()` measures whether
  the classes differ in ways unrelated to phishing (for example every
  legitimate URL being a bare home page). See features.py "scope".
* External validity: `prepare_external_validation()` evaluates on a second,
  independently collected dataset after removing any domain seen in training.
* Reliability: every random step takes a fixed seed (default 42), and the
  cleaning/split report is saved as JSON next to the data.
"""

from __future__ import annotations

import argparse
import json
import random
import string
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd
import tldextract
from sklearn.model_selection import StratifiedGroupKFold

from .features import parse_url
from .lists import BRANDS, HOSTING_PLATFORMS, SHORTENERS
from .sanitizer import MAX_URL_LENGTH, refang

SEED = 42
PHISHING, LEGITIMATE = 1, 0

# Group extractor: includes the *private* section of the Public Suffix List,
# so tenant sub-domains of shared platforms (alice.github.io, x.web.app) are
# separate groups. Each tenant is a different owner; grouping all of
# github.io together would put thousands of unrelated sites in one group.
_GROUP_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None,
                                       include_psl_private_domains=True)


_PLATFORMS_BY_LENGTH = sorted(HOSTING_PLATFORMS, key=len, reverse=True)


# ================================================================ loaders
def _frame(urls, label: int, source: str) -> pd.DataFrame:
    return pd.DataFrame({"url": list(urls), "label": label, "source": source})


def load_openphish(path: str | Path) -> pd.DataFrame:
    """OpenPhish feed (feed.txt): one phishing URL per line; '#' lines ignored."""
    lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    urls = [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]
    return _frame(urls, PHISHING, "openphish")


def load_tranco(path: str | Path, top_n: int | None = None,
                url_template: str = "https://{domain}/", source: str = "tranco") -> pd.DataFrame:
    """Tranco (or Cisco Umbrella) list: 'rank,domain' rows, optionally zipped.

    The list holds domains, not URLs, so a URL is built with `url_template`.
    Limitation for the report: these legitimate samples are home pages only,
    which creates the path shortcut measured by shortcut_audit().
    """
    df = pd.read_csv(path, header=None, names=["rank", "domain"], dtype=str,
                     compression="infer")
    df["rank"] = pd.to_numeric(df["rank"], errors="coerce")
    df = df.dropna(subset=["rank", "domain"]).sort_values("rank")
    if top_n:
        df = df.head(top_n)
    urls = [url_template.format(domain=d.strip().lower()) for d in df["domain"]]
    return _frame(urls, LEGITIMATE, source)


def load_legit_subdomain_hosts(path: str | Path, top_n: int = 200_000, max_per_domain: int = 3,
                               limit: int | None = 40_000, exclude_groups: set | None = None,
                               seed: int = SEED, source: str = "umbrella") -> pd.DataFrame:
    """Legitimate host names WITH a sub-domain, from a 'rank,host' top-sites list.

    Why: PhiUSIIL's legitimate URLs are almost all bare www.<domain> home
    pages (about 3% have another sub-domain, against about 49% of its phishing
    URLs), so models trained on it flag ordinary company hosts such as
    crm.example.com. Popular hosts with real sub-domains correct that bias.

    Filters, so the added rows are as trustworthy as a popularity list allows:
      * only the top `top_n` ranks;
      * only hosts with a sub-domain other than www (the bias being fixed);
      * no IP addresses, URL shorteners or free hosting / user-content
        platforms (a popular platform does not vouch for its tenants' pages);
      * no registered domain in `exclude_groups` (domains labelled phishing in
        the other sources);
      * at most `max_per_domain` hosts per registered domain, so a few CDNs do
        not dominate;
      * then a seeded random sample of at most `limit` hosts.
    Limitation for the report: popularity is not proof of legitimacy, and the
    rows are host names without paths.
    """
    df = pd.read_csv(path, header=None, names=["rank", "host"], dtype=str, compression="infer")
    df["rank"] = pd.to_numeric(df["rank"], errors="coerce")
    df = df.dropna(subset=["rank", "host"]).sort_values("rank").head(top_n)
    exclude_groups = exclude_groups or set()
    platforms = set(HOSTING_PLATFORMS) | set(SHORTENERS)
    keep, per_group = [], {}
    for host in df["host"].str.strip().str.lower():
        try:
            p = parse_url("https://" + host + "/")
        except ValueError:
            continue
        if p.ip_version or not p.subdomain:
            continue
        if p.root_domain in platforms or any(p.host == d or p.host.endswith("." + d) for d in platforms):
            continue
        g = group_key("https://" + host + "/")
        if g in exclude_groups or per_group.get(g, 0) >= max_per_domain:
            continue
        per_group[g] = per_group.get(g, 0) + 1
        keep.append(f"https://{p.host}/")
    if limit and len(keep) > limit:
        keep = random.Random(seed).sample(keep, limit)
    return _frame(keep, LEGITIMATE, source)


def load_phiusiil(path: str | Path, url_col: str = "URL", label_col: str = "label") -> pd.DataFrame:
    """UCI PhiUSIIL CSV. Its label is 1 = legitimate, 0 = phishing, so it is
    inverted here to the project convention (1 = phishing).

    Check the label meaning against the dataset's own documentation before
    reporting results; a flipped label silently swaps precision and recall.
    """
    df = pd.read_csv(path, usecols=[url_col, label_col])
    labels = pd.to_numeric(df[label_col], errors="coerce")
    if not set(labels.dropna().unique()) <= {0, 1}:
        raise ValueError(f"Unexpected values in '{label_col}': {sorted(labels.unique())[:10]}")
    out = pd.DataFrame({"url": df[url_col].astype(str),
                        "label": (1 - labels).astype("Int64"),
                        "source": "phiusiil"})
    return out.dropna(subset=["label"]).astype({"label": int})


# ====================================================== synthetic sample
_LEGIT_WORDS = [
    "river", "maple", "harbor", "pixel", "summit", "orbit", "cedar", "lumen",
    "nova", "atlas", "quartz", "willow", "falcon", "meadow", "cobalt", "ember",
    "metro", "civic", "garden", "studio", "press", "labs", "works", "media",
    "health", "school", "travel", "foods", "books", "music", "sports", "news",
]
_LEGIT_TLDS = ["com", "com", "com", "org", "net", "in", "co.uk", "edu", "io", "de"]
_LEGIT_PATHS = [
    "", "", "/", "/about", "/contact", "/blog/{w}-{w2}", "/products/{w}",
    "/news/2025/{w}-{w2}", "/docs/getting-started", "/account/settings",
    "/login", "/help/{w}", "/search?q={w}", "/events/{w}?page=2",
]
_PHISH_KW = ["login", "verify", "secure", "update", "banking", "account",
             "confirm", "signin", "auth", "billing", "unlock", "support"]
_RISKY = ["xyz", "top", "online", "site", "shop", "click", "info", "live", "icu"]


def _rand_str(rng: random.Random, n: int, alphabet=string.ascii_lowercase + string.digits) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _synthetic_legit_domain(rng: random.Random) -> str:
    return f"{rng.choice(_LEGIT_WORDS)}{rng.choice(_LEGIT_WORDS)}.{rng.choice(_LEGIT_TLDS)}"


def _synthetic_phish_host(rng: random.Random) -> str:
    b, k = rng.choice(BRANDS[:40]), rng.choice(_PHISH_KW)
    pattern = rng.randrange(7)
    if pattern == 0:     # brand in sub-domain of attacker domain
        return f"{b}.com.{k}-{_rand_str(rng, 5)}.{rng.choice(_RISKY)}"
    if pattern == 1:     # hyphenated look-alike
        return f"{k}-{b}-{rng.choice(_PHISH_KW)}.com"
    if pattern == 2:     # raw IPv4
        return ".".join(str(rng.randint(1, 254)) for _ in range(4))
    if pattern == 3:     # free hosting tenant
        plat = rng.choice(sorted(HOSTING_PLATFORMS - {"sites.google.com", "docs.google.com"}))
        return f"{b}-{k}-{_rand_str(rng, 4)}.{plat}"
    if pattern == 4:     # punycode homograph
        return f"xn--{_rand_str(rng, 8)}.com"
    if pattern == 5:     # DGA-like random name
        return f"{_rand_str(rng, rng.randint(10, 18))}.{rng.choice(_RISKY)}"
    return _synthetic_legit_domain(rng)   # compromised ordinary-looking site


def generate_synthetic(n: int = 4000, phishing_share: float = 0.4,
                       seed: int = SEED) -> pd.DataFrame:
    """Offline sample data that mimics real patterns, including several URLs per
    domain (so the grouped split has something to do) and some deliberately
    hard cases (legitimate login pages, phishing on ordinary-looking domains).

    For pipeline testing only: results on this data are not research findings.
    """
    rng = random.Random(seed)
    n_phish = int(n * phishing_share)
    rows: list[tuple[str, int]] = []
    while sum(lbl == LEGITIMATE for _, lbl in rows) < n - n_phish:
        dom = _synthetic_legit_domain(rng)
        host = rng.choice(["www.", "", "", "shop.", "accounts.", "blog."]) + dom
        for _ in range(rng.randint(1, 4)):
            w, w2 = rng.choice(_LEGIT_WORDS), rng.choice(_LEGIT_WORDS)
            path = rng.choice(_LEGIT_PATHS).format(w=w, w2=w2)
            scheme = "https" if rng.random() < 0.92 else "http"
            rows.append((f"{scheme}://{host}{path}", LEGITIMATE))
    for _ in range(max(1, n // 200)):     # a few legitimate shortened links
        rows.append((f"https://{rng.choice(sorted(SHORTENERS))}/{_rand_str(rng, 7)}", LEGITIMATE))
    n_legit = len(rows)
    while len(rows) - n_legit < n_phish:
        host = _synthetic_phish_host(rng)
        for _ in range(rng.randint(1, 5)):   # one kit, several paths
            k, b = rng.choice(_PHISH_KW), rng.choice(BRANDS[:40])
            path = rng.choice([
                f"/{k}/{b}/index.php", f"/wp-content/{_rand_str(rng, 6)}/{k}.html",
                f"/{b}/{k}?id={_rand_str(rng, 12)}&session={_rand_str(rng, 16)}",
                "/", f"/{_rand_str(rng, 20)}/", f"/{k}.php?email=user{rng.randint(1, 999)}%40mail.com",
            ])
            scheme = "https" if rng.random() < 0.7 else "http"
            port = f":{rng.choice([8080, 8443, 2096])}" if rng.random() < 0.05 else ""
            rows.append((f"{scheme}://{host}{port}{path}", PHISHING))
    df = pd.DataFrame(rows, columns=["url", "label"])
    df["source"] = "synthetic"
    return df.sample(frac=1.0, random_state=seed).reset_index(drop=True)


# ================================================================ cleaning
def group_key(url: str) -> str:
    """Domain group for leakage control: eTLD+1 using the full Public Suffix
    List (ICANN + private sections). IP hosts are their own group."""
    p = parse_url(url)
    if p.ip_version:
        return p.host
    # Free hosting / site-builder platforms missing from the PSL private section
    # (e.g. weeblysite.com): each tenant is a different owner, so the tenant
    # label + platform is the group, as the PSL does for github.io.
    for plat in _PLATFORMS_BY_LENGTH:
        if p.host.endswith("." + plat):
            tenant = p.host[: -len(plat) - 1].split(".")[-1]
            return f"{tenant}.{plat}"
    ext = _GROUP_EXTRACT(p.host)
    return f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else p.host


@dataclass
class CleaningReport:
    input_rows: int = 0
    dropped_empty_or_too_long: int = 0
    dropped_unparseable: int = 0
    dropped_exact_duplicates: int = 0
    dropped_label_conflicts: int = 0
    groups_with_both_labels: int = 0
    output_rows: int = 0
    class_counts: dict = field(default_factory=dict)
    source_counts: dict = field(default_factory=dict)


def _normalise(url: str) -> str:
    """Canonical form for duplicate detection: refanged, scheme/host lower-cased,
    trailing slash on an empty path, fragment removed."""
    p = parse_url(url)
    scheme = p.scheme or "http"
    netloc = p.host + (f":{p.port}" if p.port else "")
    path = p.path or "/"
    return f"{scheme}://{netloc}{path}" + (f"?{p.query}" if p.query else "")


def clean_dataset(df: pd.DataFrame) -> tuple[pd.DataFrame, CleaningReport]:
    """Remove unusable rows and record why each was removed."""
    rep = CleaningReport(input_rows=len(df))
    df = df.copy()
    df["url"] = df["url"].astype(str).str.strip().map(refang)
    ok = (df["url"].str.len() > 0) & (df["url"].str.len() <= MAX_URL_LENGTH) & (df["url"] != "nan")
    rep.dropped_empty_or_too_long = int((~ok).sum())
    df = df[ok]

    norm, groups, keep = [], [], []
    for u in df["url"]:
        try:
            norm.append(_normalise(u))
            groups.append(group_key(u))
            keep.append(True)
        except ValueError:
            norm.append(None)
            groups.append(None)
            keep.append(False)
    df = df.assign(url_norm=norm, group=groups)
    rep.dropped_unparseable = int((~pd.Series(keep, index=df.index)).sum())
    df = df[pd.Series(keep, index=df.index)]

    # Same URL with both labels: we cannot know which is right, so drop all copies.
    n_labels = df.groupby("url_norm")["label"].transform("nunique")
    rep.dropped_label_conflicts = int((n_labels > 1).sum())
    df = df[n_labels == 1]

    before = len(df)
    df = df.drop_duplicates(subset="url_norm", keep="first")
    rep.dropped_exact_duplicates = before - len(df)

    # Domains that host both classes (compromised sites, shared platforms).
    # They are kept, but the grouped split keeps them on one side.
    rep.groups_with_both_labels = int((df.groupby("group")["label"].nunique() > 1).sum())

    df = df.reset_index(drop=True)
    rep.output_rows = len(df)
    rep.class_counts = {("phishing" if k == PHISHING else "legitimate"): int(v)
                        for k, v in df["label"].value_counts().items()}
    rep.source_counts = {str(k): int(v) for k, v in df["source"].value_counts().items()}
    return df, rep


# =================================================== grouped splitting
def grouped_cv(n_splits: int = 5, seed: int = SEED) -> StratifiedGroupKFold:
    """5-fold CV that is stratified by label AND grouped by domain.

    Use with cross_validate(..., cv=grouped_cv(), groups=train['group']).
    This is stricter than plain StratifiedKFold: no domain appears in both the
    training and validation part of any fold.
    """
    return StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)


def group_train_test_split(df: pd.DataFrame, test_size: float = 0.2,
                           seed: int = SEED) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Hold-out split with no shared domain groups and roughly equal class ratios.

    Implemented as the first fold of StratifiedGroupKFold with
    n_splits = round(1 / test_size); e.g. test_size=0.2 -> 5 folds -> 20 % test.
    Because whole groups move together, the achieved test share and class
    ratio are close to, but not exactly, the requested values; the actual
    figures are written to the data report.
    """
    k = max(2, round(1 / test_size))
    splitter = StratifiedGroupKFold(n_splits=k, shuffle=True, random_state=seed)
    tr_idx, te_idx = next(splitter.split(df, df["label"], groups=df["group"]))
    train, test = df.iloc[tr_idx].reset_index(drop=True), df.iloc[te_idx].reset_index(drop=True)
    audit = leakage_audit(train, test)
    if audit["shared_groups"]:
        raise AssertionError(f"Domain leakage detected: {audit}")
    return train, test


def leakage_audit(train: pd.DataFrame, test: pd.DataFrame) -> dict:
    """Counts of overlap between two splits; every number should be 0."""
    g_tr, g_te = set(train["group"]), set(test["group"])
    h_tr = {parse_url(u).host for u in train["url"]}
    h_te = {parse_url(u).host for u in test["url"]}
    return {
        "shared_groups": len(g_tr & g_te),
        "shared_hosts": len(h_tr & h_te),
        "shared_urls": len(set(train["url_norm"]) & set(test["url_norm"])),
        "train_rows": len(train), "test_rows": len(test),
        "train_groups": len(g_tr), "test_groups": len(g_te),
        "train_phishing_share": round(float(train["label"].mean()), 4),
        "test_phishing_share": round(float(test["label"].mean()), 4),
    }


def prepare_external_validation(external: pd.DataFrame, train: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Clean an external dataset and drop any domain group seen in training,
    so the external score measures generalisation to unseen domains."""
    ext, rep = clean_dataset(external)
    seen = set(train["group"])
    mask = ext["group"].isin(seen)
    info = {"external_rows_after_cleaning": len(ext),
            "dropped_overlapping_with_train": int(mask.sum()),
            "cleaning": asdict(rep)}
    ext = ext[~mask].reset_index(drop=True)
    info["external_rows_final"] = len(ext)
    return ext, info


# ============================================== shortcut (bias) audit
def shortcut_audit(df: pd.DataFrame, threshold: float = 0.5) -> dict:
    """Compare simple URL properties between classes.

    A large gap in a property that has nothing to do with phishing (e.g. 100 %
    of legitimate URLs have no path because the source is a domain list)
    means a model can score highly by learning how the dataset was built.
    `threshold` is the absolute gap in share above which a property is flagged;
    0.5 is a judgement call for this project, not a standard value.
    """
    rows = []
    for u, lbl in zip(df["url"], df["label"]):
        p = parse_url(u)
        rows.append({"label": lbl, "https": p.scheme == "https",
                     "www": p.host.startswith("www."),
                     "has_path": p.path not in ("", "/"),
                     "has_query": bool(p.query), "length": len(p.url)})
    t = pd.DataFrame(rows)
    out, flagged = {}, []
    for col in ["https", "www", "has_path", "has_query"]:
        ph = float(t.loc[t.label == PHISHING, col].mean())
        lg = float(t.loc[t.label == LEGITIMATE, col].mean())
        out[col] = {"phishing_share": round(ph, 3), "legitimate_share": round(lg, 3)}
        if abs(ph - lg) >= threshold:
            flagged.append(col)
    out["median_length"] = {
        "phishing": float(t.loc[t.label == PHISHING, "length"].median()),
        "legitimate": float(t.loc[t.label == LEGITIMATE, "length"].median()),
    }
    out["flagged_shortcuts"] = flagged
    out["recommendation"] = (
        "Report host-scope features as the main result and full-URL scope as a comparison."
        if flagged else "No large class gap in URL structure.")
    return out


# =============================================== fold-safe model pipeline
def make_model_pipeline(estimator, balance: str = "class_weight", scale: bool = True,
                        seed: int = SEED):
    """Wrap a classifier so preprocessing and resampling are fitted per fold.

    balance:
      "smote"        - SMOTE oversampling inside the training fold only
                       (imblearn's Pipeline skips samplers at predict time).
      "class_weight" - no resampling; sets class_weight="balanced" if the
                       estimator supports it. For XGBoost, set
                       scale_pos_weight = (#legitimate / #phishing) of the
                       training data instead (done in train_eval.py).
      "none"         - neither.
    Scaling matters for Logistic Regression and SVM; trees ignore it, but it is
    kept for all models so every model sees identical preprocessing.
    """
    from imblearn.over_sampling import SMOTE
    from imblearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    if balance not in ("smote", "class_weight", "none"):
        raise ValueError("balance must be 'smote', 'class_weight' or 'none'")
    if balance == "class_weight" and "class_weight" in estimator.get_params():
        estimator.set_params(class_weight="balanced")
    steps = []
    if scale:
        steps.append(("scaler", StandardScaler()))
    if balance == "smote":
        steps.append(("smote", SMOTE(random_state=seed)))
    steps.append(("clf", estimator))
    return Pipeline(steps)


# ================================================================ orchestration
def build_dataset(*, sample: bool = False, n_sample: int = 4000,
                  openphish: str | None = None, tranco: str | None = None,
                  tranco_top: int | None = None, phiusiil: str | None = None,
                  phiusiil_as_main: bool = False, legit_hosts: str | None = None,
                  legit_hosts_limit: int = 40_000, legit_hosts_top: int = 200_000, out_dir: str | Path = "data/processed",
                  test_size: float = 0.2, seed: int = SEED) -> dict:
    """Load -> clean -> grouped split -> audits -> save CSVs and a JSON report.

    Main data: synthetic (sample=True), or OpenPhish + Tranco, or PhiUSIIL
    alone (phiusiil_as_main=True, useful when the live feeds are unavailable).
    If PhiUSIIL is given and is not the main data, it becomes the external
    validation set.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    parts = []
    if sample:
        parts.append(generate_synthetic(n_sample, seed=seed))
    if openphish:
        parts.append(load_openphish(openphish))
    if tranco:
        parts.append(load_tranco(tranco, top_n=tranco_top))
    if phiusiil and phiusiil_as_main:
        parts.append(load_phiusiil(phiusiil))
    if legit_hosts:
        phish_groups = set()
        for part in parts:
            ph = part[part["label"] == PHISHING]["url"]
            for u in ph:
                try:
                    phish_groups.add(group_key(u))
                except ValueError:
                    pass
        parts.append(load_legit_subdomain_hosts(legit_hosts, top_n=legit_hosts_top, limit=legit_hosts_limit,
                                                exclude_groups=phish_groups, seed=seed))
    if not parts:
        raise SystemExit("No data: use --sample, or give --openphish/--tranco or --phiusiil --phiusiil-as-main.")

    raw = pd.concat(parts, ignore_index=True)
    data, clean_rep = clean_dataset(raw)
    if data["label"].nunique() < 2:
        raise SystemExit("Both classes are needed (phishing and legitimate).")
    train, test = group_train_test_split(data, test_size=test_size, seed=seed)

    report = {
        "seed": seed, "test_size_requested": test_size,
        "cleaning": asdict(clean_rep),
        "leakage_audit": leakage_audit(train, test),
        "shortcut_audit": shortcut_audit(data),
    }
    cols = ["url", "label", "source", "group"]
    train[cols].to_csv(out / "train.csv", index=False)
    test[cols].to_csv(out / "test.csv", index=False)

    if phiusiil and not phiusiil_as_main:
        ext, ext_info = prepare_external_validation(load_phiusiil(phiusiil), train)
        ext[cols].to_csv(out / "external_validation.csv", index=False)
        report["external_validation"] = ext_info
        report["external_shortcut_audit"] = shortcut_audit(ext) if len(ext) else {}

    (out / "data_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Build leak-free train/test splits.")
    ap.add_argument("--sample", action="store_true", help="use the offline synthetic generator")
    ap.add_argument("--n-sample", type=int, default=4000)
    ap.add_argument("--openphish", help="path to OpenPhish feed.txt")
    ap.add_argument("--tranco", help="path to Tranco (or Umbrella) rank,domain CSV/ZIP")
    ap.add_argument("--tranco-top", type=int, help="use only the top N domains")
    ap.add_argument("--phiusiil", help="path to PhiUSIIL_Phishing_URL_Dataset.csv")
    ap.add_argument("--phiusiil-as-main", action="store_true",
                    help="train/test on PhiUSIIL instead of using it as external validation")
    ap.add_argument("--legit-hosts", help="top-sites 'rank,host' list (e.g. Cisco Umbrella top-1m zip): adds "
                                          "legitimate hosts with sub-domains to correct the PhiUSIIL bias")
    ap.add_argument("--legit-hosts-limit", type=int, default=40_000)
    ap.add_argument("--legit-hosts-top", type=int, default=200_000, help="use only the top N ranks of the list")
    ap.add_argument("--out", default="data/processed")
    ap.add_argument("--test-size", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=SEED)
    a = ap.parse_args(argv)
    rep = build_dataset(sample=a.sample, n_sample=a.n_sample, openphish=a.openphish,
                        tranco=a.tranco, tranco_top=a.tranco_top, phiusiil=a.phiusiil,
                        phiusiil_as_main=a.phiusiil_as_main, legit_hosts=a.legit_hosts,
                        legit_hosts_limit=a.legit_hosts_limit, legit_hosts_top=a.legit_hosts_top, out_dir=a.out,
                        test_size=a.test_size, seed=a.seed)
    print(json.dumps(rep, indent=2))


if __name__ == "__main__":
    np.random.seed(SEED)
    main()
