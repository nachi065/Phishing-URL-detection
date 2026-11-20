# SOC-Lite Phishing URL Analyst (Streamlit prototype)

DCA3202 capstone: *AI-Based Phishing URL Detection: A Comparative Analysis of Machine Learning Models*.

This folder is a new, self-contained codebase. The earlier Flask app in the repository root is left untouched.

**Build status:** complete. It has the data pipeline, features, the five-model benchmark with hypothesis tests, and the multipage Streamlit app (dashboard, URL tester with an exact score breakdown, batch scanner, model evaluation, threat feeds), and 45 offline tests.

## Folder structure

```
soc_prototype/
├── app.py                      # Streamlit app: Dashboard, Test a URL, Batch Scanner, Scan History, Model Evaluation, Threat Feeds
├── ui/                         # design tokens (tokens.css), escaped HTML components, chart styling, logo
├── .streamlit/config.toml      # light/dark theme, fonts, telemetry off
├── docs/UI_AUDIT.md            # UI/UX audit, design system, contrast measurements
├── train_eval.py               # 5-model benchmark, hypothesis tests, 300-DPI charts, model bundle
├── requirements.txt
├── pytest.ini
├── socguard/                   # the library the app and training script import
│   ├── sanitizer.py            # Zero-touch Privacy Guard: strip/redact, defang, safe pivots
│   ├── features.py             # 31 lexical features + optional RDAP/DNS host lookups
│   ├── data_pipeline.py        # loaders, cleaning, domain-grouped split, leakage/shortcut audits
│   ├── model_io.py             # save/load the model bundle, exact score breakdown (TreeSHAP / LR)
│   ├── audit.py                # SQLite audit log + JSON IOC report
│   ├── threat_intel.py         # feed settings, download, local store, matching, live test
│   └── lists.py                # curated keywords, brands, shorteners, hosting platforms
├── tests/
│   ├── test_step1.py           # 27 tests: sanitizer, features, pipeline
│   ├── test_step2.py           # 10 tests: statistics, training run, bundle, breakdown, audit log, app pages, live test
│   └── test_threat_intel.py    # 8 tests: feed parsing (incl. CSV column), matching, verdict policy, settings
├── data/
│   ├── raw/                    # put openphish feed.txt, tranco.csv, PhiUSIIL CSV here (git-ignored)
│   └── processed/              # train.csv, test.csv, external_validation.csv, data_report.json
├── cache/host_lookup.json      # RDAP/DNS cache (created on first lookup)
├── outputs/
│   ├── charts/                 # 300-DPI PNGs for the report
│   ├── models/                 # winning model, scaler.joblib, feature_schema.joblib/.json
│   └── reports/                # benchmark CSV/Markdown, CV folds, hypothesis tests, run_info
└── audit_logs.db               # SQLite scan log, created by the app (git-ignored)
```

## Quick start (Windows PowerShell)

```powershell
cd soc_prototype
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python -m pytest                                  # 45 offline tests (about 1 minute)
python -m socguard.sanitizer                      # demo of the Privacy Guard
python -m socguard.features                       # prints the feature table + a demo
python -m socguard.data_pipeline --sample         # synthetic data -> data/processed/
python train_eval.py                              # benchmark -> outputs/
streamlit run app.py                              # opens the dashboard in the browser
```

`python train_eval.py --sample` does the synthetic data step and the benchmark in one go. Useful options: `--max-train 0` uses every training row (SVM becomes slow), `--no-tune` skips tuning, `--balance smote` switches to SMOTE, and `--scopes host` runs one feature scope only.

With real data:

```powershell
# OpenPhish + Tranco as the main data, PhiUSIIL as external validation
python -m socguard.data_pipeline --openphish data/raw/feed.txt --tranco data/raw/tranco.csv --tranco-top 20000 --phiusiil data/raw/PhiUSIIL_Phishing_URL_Dataset.csv

# PhiUSIIL alone (if the live feeds are not available)
python -m socguard.data_pipeline --phiusiil data/raw/PhiUSIIL_Phishing_URL_Dataset.csv --phiusiil-as-main
```

The Cisco Umbrella list (`rank,domain`, zipped) can be passed to `--tranco` because it has the same layout. Check each source's terms of use before downloading.

## The app's pages

| Page | What it shows |
|---|---|
| Dashboard | KPI tiles, verdicts per day, which source flagged each URL, score distribution against the threshold, most-flagged domains, impersonated brands, latest detections, the deployed model and feed health. |
| Test a URL | Sample inputs, a verdict banner, separate cards for the ML score, threat-feed evidence and the final rule-based decision, lexical/host signal tiles, rule indicators, Privacy Guard actions, and tabs with the exact score breakdown, feature vector, URL structure, pivots and Markdown/JSON downloads. |
| Batch Scanner | A CSV of URLs (a sample CSV is downloadable), scanned and logged to `audit_logs.db`, with a JSON IOC export. A label column (`label`, `is_phishing`, ...) grades the batch: ML-only and final-verdict precision, recall and F1. |
| Scan History | The audit log with filters (verdict, source, mode, domain, date), row selection with a copyable defanged indicator, and CSV/JSON export of the filtered rows. |
| Model Evaluation | Best-model tiles, a side-by-side table of the five models, a metric dot plot, prediction-time and feature-importance charts, the 300-DPI report figures, hypothesis tests, and the live test. |
| Threat Feeds | Feed health tiles, one card per feed with an on/off switch, update and upload actions, and feed settings. |

The sidebar holds the scoring mode (Hybrid = feeds and ML, or ML only), the decision threshold, how URLs are shown (plain text that is not clickable, or defanged) and the optional host lookups. The UI layer is in `ui/` (design tokens, escaped HTML components, chart styling) and `.streamlit/config.toml` (light and dark themes). See `docs/UI_AUDIT.md` for the audit, the design tokens and the contrast measurements.

**How the score breakdown is computed.** For XGBoost, the contributions are TreeSHAP values from `booster.predict(..., pred_contribs=True)`. They are in log-odds, and base value + contributions = the model's margin, so sigmoid(margin) is exactly the probability shown. For Logistic Regression, each contribution is coefficient × scaled feature value, plus the intercept. For other models, the app falls back to an approximate method (replacing one feature at a time with a typical legitimate value) and labels it as approximate.

## Label convention

`1 = phishing` (positive class), `0 = legitimate`. PhiUSIIL uses the opposite (1 = legitimate), and `load_phiusiil()` inverts it.

## Validity and reliability controls (report, Research Methodology item 7)

| Threat | Control | Where |
|---|---|---|
| Same domain in train and test (phishing kits reuse a domain with many paths) | Stratified, domain-grouped split and CV (`StratifiedGroupKFold`, group = eTLD+1 incl. private PSL suffixes) | `group_train_test_split`, `grouped_cv` |
| Proof that no leakage happened | Overlap counts of groups, hosts and URLs (all must be 0) | `leakage_audit` |
| SMOTE / scaling seeing test data | imblearn `Pipeline`, so both are fitted per training fold | `make_model_pipeline` |
| Dataset shortcut (legitimate URLs are bare home pages) | Class-gap audit + host-only feature scope | `shortcut_audit`, `features.extract_features(scope="host")` |
| Generalisation to new data | External set with training domains removed | `prepare_external_validation` |
| Reproducibility | Fixed seed 42, JSON data report saved next to the data | `build_dataset` |

### Result of the shortcut audit on PhiUSIIL (run 2026-11-20)

| Property | Phishing | Legitimate |
|---|---|---|
| https | 48.4 % | 100 % |
| starts with `www.` | 41.7 % | 100 % |
| has a path | 27.1 % | 0 % |

234,689 rows after cleaning (1,104 duplicates and 2 label conflicts removed). The grouped 80/20 split gave 187,751 / 46,938 rows with 0 shared domains and 42.5 % phishing on both sides. Because of the gaps above, the host-scope features should be the headline result, with full-URL features reported as the comparison.

## Benchmark method (train_eval.py)

* The same features and preprocessing (a StandardScaler inside each fold) are used for every model: Logistic Regression, Decision Tree, Random Forest, SVM (RBF) and XGBoost.
* Light tuning uses a small grid with grouped 3-fold CV on a 5,000-row grouped subsample, optimising F1.
* The models are then compared with 5-fold stratified, domain-grouped CV, and evaluated once on the untouched hold-out test set.
* **Model selection:** the deployed model has the highest mean CV F2-score. F2 counts recall twice as much as precision, and the test set is not used to choose.
* **Hypothesis tests:** the better ensemble (Random Forest or XGBoost) is compared with the Logistic Regression baseline using:
  * the corrected resampled t-test on the CV folds (Nadeau and Bengio, 2003),
  * the exact McNemar test on the test set (Dietterich, 1998),
  * a bootstrap confidence interval for the difference in recall.
* **SVM probabilities:** these come from `CalibratedClassifierCV(SVC(), method="sigmoid", ensemble=False)`. scikit-learn 1.9 deprecates `SVC(probability=True)` and recommends this replacement. Both use Platt scaling.
* **Latency** is reported twice: one URL at a time including feature extraction (what the inspector does), and model-only in batch. The figures depend on the machine they were measured on.
* **Saved model:** XGBoost is saved with its own JSON format, because a pickled XGBoost model failed to load on Windows with Python 3.14 in the earlier build. Other models use joblib.

## Committed results (PhiUSIIL, run 2026-11-20)

`outputs/` contains a real run so the app works straight after cloning. The run used PhiUSIIL as the main dataset, because OpenPhish and Tranco could not be downloaded from the build environment. Training used a grouped subsample of 18,775 of the 187,751 training rows (`--max-train 20000`). All 46,938 hold-out rows were used for testing.

| Scope | Best model by CV F2 | Test recall | Test F1 | Test ROC-AUC |
|---|---|---|---|---|
| Host-name features (deployed) | XGBoost | 0.681 | 0.783 | 0.855 |
| Full-URL features | XGBoost | 0.994 | 0.997 | 0.999 |

How to read this:

* The gap between the two rows is the dataset shortcut found by the audit, not real detection skill. The host-name result is the honest one.
* In the CV t-tests, XGBoost was not significantly better than Logistic Regression on recall (one-sided p = 0.35 for host features).
* McNemar did find a difference in the two models' overall error rates on the test set (p = 0.0002), but the recall gain is only +0.2 percentage points.

The full numbers are in `outputs/reports/`. Single-URL latency for Random Forest (about 60 to 75 ms) is inflated by its `n_jobs=-1` setting, which adds overhead when predicting one row.

## Threat-intel feeds (socguard/threat_intel.py, Threat Feeds page)

The app can check URLs against local copies of public feeds, alongside the ML score.

* **Settings:** use the *Threat Feeds* page to switch each feed on or off with its own toggle, edit their URLs, add your own, and see each feed's last update, entry count and last error. Settings are saved to `config/feeds.json`, and the feed data to `intel/intel.db`. Both stay on your machine and are git-ignored.
* **Defaults:** OpenPhish Community, Phishing.Database ACTIVE, Tranco Top Sites, and Cisco Umbrella (disabled). Check each provider's terms of use before you enable a feed.
* **Offline fallback:** if your network blocks a feed, download the file in a browser and load it with *Load a downloaded file*.
* **Feed formats:** `lines` (one URL or domain per line), `rank_csv` (rank,domain lists such as Tranco and Umbrella), and `csv` (any CSV; name the URL column in the *column* field).
* **Command line:** `python -m socguard.threat_intel refresh` (or `refresh --force`, `status`, `livetest --n 1000`).
* **Verdict policy:**
  * A feed listing the exact URL makes the verdict phishing.
  * A feed listing the same host also makes it phishing, except on shared platforms and popular sites.
  * A match on the domain alone only adds a note.
  * If the domain is on a popular-sites list and the ML model says phishing, the verdict becomes *needs review*.
* **Live test:** the ML model alone scores fresh feed URLs against popular home pages, with domains used in training excluded. Feed matching is off during the test, so the feed is not tested against itself.

Live test on 2026-11-20 (1,000 Phishing.Database URLs against 1,000 Umbrella domains, deployed host-feature XGBoost):

* Recall was 62%.
* The false-alarm rate on popular domains was about 30%, against 4% on PhiUSIIL's own legitimate test URLs.

The model trained on PhiUSIIL does not transfer well to these popular domains. Retraining with a top-sites list as the legitimate class would probably help, but that changes the study design, so it has not been done here.

## Features

Generated with `python -m socguard.features`:

| # | Feature | Group | Description | Security rationale |
|---|---|---|---|---|
| 1 | `url_length` | Length | Characters in the full URL. | Long URLs can hide the real domain off-screen and carry encoded payloads. |
| 2 | `hostname_length` | Length | Characters in the host name. | Phishing hosts often stack brand names and words into long sub-domains. |
| 3 | `path_length` | Length | Characters in the path. | Phishing kits are often deployed in deep, long folder paths on compromised sites. |
| 4 | `query_length` | Length | Characters in the query string. | Long queries can carry redirect targets, victim IDs or encoded data. |
| 5 | `longest_token_length` | Length | Longest alphanumeric run between delimiters. | Random strings (kit IDs, hashes) produce unusually long tokens. |
| 6 | `count_dots` | Counts | Number of '.' characters. | Many dots usually mean many sub-domain levels (brand.com.evil.xyz). |
| 7 | `count_hyphens` | Counts | Number of '-' characters. | Hyphenated look-alikes such as secure-paypal-login are common. |
| 8 | `count_underscores` | Counts | Number of '_' characters. | Unusual in host names; common in generated file and folder names. |
| 9 | `count_digits` | Counts | Number of digits. | Generated domains and IP-like strings contain many digits. |
| 10 | `count_at` | Counts | Number of '@' characters. | Browsers ignore text before '@' in the authority, a classic way to hide the real host. |
| 11 | `count_question` | Counts | Number of '?' characters. | More than one '?' suggests a nested or redirect URL. |
| 12 | `count_equals` | Counts | Number of '=' characters. | Counts query parameters; redirect and tracking chains add many. |
| 13 | `count_percent` | Counts | Number of '%' characters. | Percent-encoding is used to obfuscate keywords and hosts. |
| 14 | `count_ampersand` | Counts | Number of '&' characters. | Counts chained query parameters. |
| 15 | `slash_depth` | Counts | Number of '/' in the path. | Deep paths are typical of kits uploaded into compromised CMS folders. |
| 16 | `has_ipv4` | Structure | Host is an IPv4 address (dotted, decimal or hex form). | Legitimate brands use domain names; raw IPs avoid domain registration and takedown. |
| 17 | `has_ipv6` | Structure | Host is an IPv6 literal. | Same reasoning as IPv4; rare for legitimate public sites. |
| 18 | `is_https` | Structure | Scheme is https. | Weak signal today: free certificates mean most phishing also uses https. |
| 19 | `nonstandard_port` | Structure | An explicit port other than 80/443. | Odd ports point to ad-hoc servers and compromised hosts. |
| 20 | `subdomain_count` | Structure | Sub-domain labels before the registered domain (a leading 'www' is ignored). | Deep sub-domains push the real registered domain out of view. |
| 21 | `is_shortener` | Structure | Registered domain is a known URL shortener. | Shorteners hide the final destination from the user and from filters. |
| 22 | `has_punycode` | Structure | Host contains an 'xn--' label. | Punycode enables homograph attacks with look-alike Unicode letters. |
| 23 | `risky_tld` | Structure | Top-level domain is on a curated list of cheap, abuse-prone TLDs. | Cheap TLDs are registered in bulk for short-lived campaigns. |
| 24 | `is_hosting_platform` | Structure | Host is on a free hosting / site-builder platform. | Anyone can publish a page there in minutes, so phishers abuse them. |
| 25 | `has_userinfo` | Structure | URL has a 'user[:pass]@' part before the host. | Used to make the URL start with a trusted-looking name. |
| 26 | `double_slash_in_path` | Structure | Path contains '//'. | Often a sign of an embedded redirect URL. |
| 27 | `hostname_entropy` | Information | Shannon entropy (bits/char) of the host name. | Algorithmically generated domains look random and score high. |
| 28 | `path_entropy` | Information | Shannon entropy (bits/char) of the path. | Random kit folders and tokens raise path entropy. |
| 29 | `digit_letter_ratio` | Information | Digits divided by letters in the URL. | Human-chosen names are mostly letters; generated strings are not. |
| 30 | `suspicious_keyword_count` | Information | Distinct lure words present (login, verify, secure, update, banking, account, confirm, ...). | Credential-harvesting pages name the action they want the victim to take. |
| 31 | `brand_impersonation` | Information | A high-value brand name appears in the URL but the registered domain is not that brand. | Core of phishing: borrowing a trusted name on a domain the brand does not own. |
| 32 | `domain_age_days` | Host lookup (optional) | Days since domain registration via RDAP; -1 if unknown. | Phishing domains are often days old; established brands are years old. |
| 33 | `dns_a_record` | Host lookup (optional) | 1 if the domain resolves (A/AAAA), 0 if not, -1 if unknown. | Taken-down or never-configured domains do not resolve. |
| 34 | `dns_mx_record` | Host lookup (optional) | 1 if the domain has MX records, 0 if not, -1 if unknown. | Real organisations receive mail; throwaway phishing domains often do not. |

`scope="host"` keeps the 17 features that are meaningful for a host name alone.

## Things to verify (not tested from the build environment)

- `streamlit.testing` (used in `test_step2.py`) is newer Streamlit API. If that one test fails after a Streamlit upgrade, check the Streamlit docs.
- The RDAP lookup (`https://rdap.org/domain/<name>`) and the Netcraft pivot URL format could not be reached from the build environment's network. Check both on your own connection before the demo.
- The CheckPhish pivot links to the site's home page, because I could not confirm a URL format that pre-fills a domain.
- Tests passed on Linux with Python 3.13 and 3.14; Windows has not been tested yet.
