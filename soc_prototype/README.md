# SOC-Lite Phishing URL Analyst (Streamlit prototype)

DCA3202 capstone: *AI-Based Phishing URL Detection: A Comparative Analysis of Machine Learning Models*.

This folder is the current build of the project: a self-contained codebase with its own requirements. The earlier Flask app (PhishGuard) in the repository root is kept as the first prototype and is not changed by this folder.

**Build status (2026-11-20):** complete. It contains:

* a leak-free data pipeline and 31 lexical URL features;
* the five-model benchmark with hypothesis tests and 300-DPI report charts;
* threat-intel feeds;
* a multipage Streamlit app: Dashboard, Test a URL, Batch Scanner, Scan History, Model Evaluation and Threat Intelligence, with light and dark themes;
* 66 offline tests.

The app works on the text of a URL only. It never opens, fetches or renders a submitted URL.

## Run the app

You need **Python 3.12 or newer**. The pinned versions in `requirements.txt` were tested with Python 3.13 and 3.14. Run the commands below from the `soc_prototype` folder. The first start needs internet to install packages and takes a few minutes. After that, the app opens at http://localhost:8501.

**Windows, one click:** double-click `run.bat`. It creates `.venv` on the first run, installs the packages and starts the app. Close the window, or press Ctrl+C, to stop.

**Windows, Command Prompt (manual):**

```bat
cd "E:\path\to\phishing-url-detection\soc_prototype"
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m pytest -q
.venv\Scripts\python -m streamlit run serve.py
```

`serve.py` starts the app plus the browser extension's check route on the same port. `streamlit run app.py` also works, without that route.

`.venv\Scripts\python -m pytest -q` runs the 66 offline tests (about a minute). In PowerShell, the same commands work.

**macOS / Linux:** run `./run.sh`, or:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m streamlit run serve.py
```

The trained model and the benchmark results are committed in `outputs/`, so the app works straight after cloning. Training is only needed if you want to reproduce or change the results (see *Reproduce the results*).

## Public demo (Streamlit Community Cloud)

The app can be published as a public web link from this GitHub repository:

1. Sign in at share.streamlit.io with the GitHub account that owns the repository and choose *Create app*.
2. Repository: this repository, branch `main`, main file path `soc_prototype/app.py`.
3. Under *Advanced settings*, choose the newest Python version offered (the pins in `requirements.txt` need Python 3.12 or later), and paste this into *Secrets*:

   ```toml
   SOCLITE_PUBLIC_DEMO = "1"
   ```

4. Deploy. The first start installs the requirements and downloads the free threat feeds, so it takes a few minutes.

Public demo mode lets visitors test, compare and batch-scan URLs, but hides the API-key, feed and browser-extension settings. Scans are written to the app's own audit log, so other visitors can see them on Scan History; the sidebar says so. The browser extension needs `serve.py` on your own computer and does not work with the hosted copy.

## Update an existing copy

```bat
cd "E:\path\to\phishing-url-detection"
git pull
cd soc_prototype
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m streamlit run app.py
```

* Stop the running app (Ctrl+C) before pulling, and start it again afterwards. Streamlit does not reload changed modules in `ui/` or `socguard/` on its own.
* The pip step is only needed when `requirements.txt` changed. Running it when nothing changed does no harm.
* Your local data is git-ignored and kept on update: the scan log (`audit_logs.db`), downloaded feeds (`intel/`), feed settings (`config/feeds.json`) and data files (`data/raw`, `data/processed`).

## Demo walkthrough (about 5 minutes)

1. **Threat Intelligence:** click *Update all that are due* once, so the feeds have entries. Each feed card shows its status, number of entries and last update.
2. **Test a URL:** click the sample *Brand lookalike* and then *Analyze URL*. Show:
   * the verdict banner;
   * the three separate cards: ML score, threat-feed evidence and final decision;
   * the signal tiles and rule indicators;
   * the *Score breakdown* tab, where the feature contributions add up exactly to the probability.
3. Try *Benign site* and *Raw IP host* to show a low and a high score.
4. **Batch Scanner:** download *Sample CSV*, upload it and click *Run batch scan*. Because the file has a `label` column, the page also grades the model. Export the IOC report.
5. **Scan History:** filter by verdict, select a row and copy its URL.
6. **Dashboard:** the totals and charts now include the demo scans.
7. **Model Evaluation:** the five-model comparison, charts, hypothesis tests and the live test against current feeds.

Sidebar settings: *Scoring* (Hybrid uses the feeds and the ML model; ML only ignores the feeds), *Decision threshold*, *Show URLs as* (plain text or defanged), *Domain-age check* (on by default, see the verdict policy) and *Host lookups* (off by default). The theme is chosen in the menu at the top right (⋮): System, Light or Dark.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Feeds show 0 entries | Open *Threat Intelligence* and click *Download now* or *Update all that are due*. If your network blocks a feed, download its file in a browser and use *Load a downloaded file*. |
| "No trained model found" | The `outputs/models` folder is missing. Pull the repository again, or run `python train_eval.py --sample`. |
| Changes do not appear after an update | Stop the app with Ctrl+C and start it again. |
| Fonts look different offline | The app loads Inter and JetBrains Mono from Google Fonts. Without internet, it uses the system fonts, which is expected. |
| Port 8501 is busy | Close the other program using it. `python -m streamlit run serve.py --server.port 8502` works for the app, but the browser extension only talks to port 8501. |
| Starting fresh with an empty scan log | Stop the app and delete `audit_logs.db`. It is created again on the next scan. |

## Folder structure

```
soc_prototype/
├── app.py                      # Streamlit app: Dashboard, Test a URL, Batch Scanner, Scan History, Model Evaluation, Threat Intelligence
├── serve.py                    # app.py plus /api/soclite/check for the browser extension, same port
├── browser_extension/          # SOC-Lite Phishing Guard (Chrome/Edge/Brave, Manifest V3)
├── run.bat / run.sh            # one-click start (creates .venv on the first run)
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
├── config/feeds.json           # your feed settings (created by the app, git-ignored)
├── intel/intel.db              # downloaded feed indicators (git-ignored)
└── audit_logs.db               # SQLite scan log, created by the app (git-ignored)
```

## Reproduce the results (command line)

With the virtual environment active (`.venv\Scripts\activate` in Command Prompt, `.venv\Scripts\Activate.ps1` in PowerShell, `source .venv/bin/activate` on macOS/Linux):

```bat
python -m pytest                                  # 66 offline tests (about 1 minute)
python -m socguard.sanitizer                      # demo of the Privacy Guard
python -m socguard.features                       # prints the feature table + a demo
python -m socguard.data_pipeline --sample         # synthetic data -> data/processed/
python train_eval.py                              # benchmark -> outputs/
python -m streamlit run app.py                    # opens the dashboard in the browser
```

`train_eval.py` overwrites `outputs/`. Restart the app afterwards.

`python train_eval.py --sample` does the synthetic data step and the benchmark in one go. Useful options: `--max-train 0` uses every training row (SVM becomes slow), `--no-tune` skips tuning, `--balance smote` switches to SMOTE, and `--scopes host` runs one feature scope only.

With real data:

```bat
# OpenPhish + Tranco as the main data, PhiUSIIL as external validation
python -m socguard.data_pipeline --openphish data/raw/feed.txt --tranco data/raw/tranco.csv --tranco-top 20000 --phiusiil data/raw/PhiUSIIL_Phishing_URL_Dataset.csv

# PhiUSIIL alone (if the live feeds are not available)
python -m socguard.data_pipeline --phiusiil data/raw/PhiUSIIL_Phishing_URL_Dataset.csv --phiusiil-as-main

# What the committed run used: PhiUSIIL + legitimate sub-domain hosts from the Umbrella top 200,000
python -m socguard.data_pipeline --phiusiil data/raw/PhiUSIIL_Phishing_URL_Dataset.csv --phiusiil-as-main --legit-hosts data/raw/top-1m.csv.zip
```

`--legit-hosts` adds up to 40,000 legitimate host names that have a real sub-domain (`crm.example.com`), at most 3 per registered domain, without IP addresses, shorteners, free-hosting platforms or any domain labelled phishing elsewhere (`--legit-hosts-limit`, `--legit-hosts-top`). Why: see *Sub-domain bias* below.

The Cisco Umbrella list (`rank,domain`, zipped) can be passed to `--tranco` because it has the same layout. Check each source's terms of use before downloading.

## The app's pages

| Page | What it shows |
|---|---|
| Dashboard | Time-range filter (24 h, 7 days, 30 days, all); KPI tiles; verdicts per day; which source flagged each URL; *What the hybrid added* (ML verdict vs final verdict matrix); score distribution; threshold what-if; top risk signals and riskiest TLDs among flagged URLs; activity by day and hour; external reputation summary; a review queue of scores near the threshold; most-flagged domains, impersonated brands, latest detections, the deployed model and feed health. |
| Test a URL | Sample inputs, a verdict banner, separate cards for the ML score, threat-feed evidence and the final rule-based decision, lexical/host signal tiles, rule indicators, Privacy Guard actions, and tabs with the exact score breakdown, feature vector, URL structure, pivots and Markdown/JSON downloads. |
| Compare Models | One URL scored by all five models side by side: each model's verdict, P(phishing), confidence and prediction time, a chart against the threshold, the overall test-set comparison and the adversarial-evasion results. |
| Batch Scanner | URLs pasted one per line, or a CSV upload (a sample CSV is downloadable), scanned and logged to `audit_logs.db`, with a JSON IOC export. A label column (`label`, `is_phishing`, ...) grades the batch: ML-only and final-verdict precision, recall and F1. |
| Scan History | The audit log with filters (verdict, source, mode, domain, date), row selection with a copyable URL, and CSV/JSON export of the filtered rows. |
| Model Evaluation | Best-model tiles, a side-by-side table of the five models, a metric dot plot, prediction-time and feature-importance charts, the 300-DPI report figures, hypothesis tests, the adversarial-evasion test (objective O8) and the live test. |
| Threat Intelligence | A catalogue of every source (free or API key), free feeds with an on/off switch that downloads the latest list when switched on, API integrations whose switch opens the key fields with *Save and test*, update and upload actions, and feed settings. |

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

### Sub-domain bias and the fix (2026-12-13)

Batch scans of ordinary company hosts (for example 52 `*.company.com` sub-domains) were almost all flagged. The cause: only about 3 % of PhiUSIIL's legitimate hosts have a sub-domain other than `www`, against about 48.5 % of its phishing hosts, so `subdomain_count` acted as a second shortcut. The committed run therefore adds 39,998 filtered Umbrella hosts with real sub-domains to the legitimate class (`--legit-hosts`). After cleaning: 274,687 rows (234,689 PhiUSIIL + 39,998 Umbrella); grouped split 219,749 / 54,938 rows, 0 shared domains, 36.4 % phishing on both sides. Free-hosting tenants (`shop.weeblysite.com`) are now their own domain group, as the Public Suffix List already does for `github.io`.

Effect on the 52 company hosts, flagged before → after: Logistic Regression 51 → 2, SVM 51 → 0, XGBoost 51 → 13, Random Forest 51 → 27, Decision Tree 51 → 41. Adding 90,000 hosts instead of 40,000 did not help the tree models further. A model that only reads the URL text cannot tell a long, real company sub-domain from a phishing one, so the app adds a **domain-age check** (synopsis step 4.4, WHOIS/RDAP): see the verdict policy below.

## Benchmark method (train_eval.py)

* The same features and preprocessing (a StandardScaler inside each fold) are used for every model: Logistic Regression, Decision Tree, Random Forest, SVM (RBF) and XGBoost.
* Light tuning uses a small grid with the same stratified, domain-grouped 5-fold CV (synopsis step 4.5) on a 5,000-row grouped subsample, optimising F1.
* The models are then compared with 5-fold stratified, domain-grouped CV, and evaluated once on the untouched hold-out test set.
* **Model selection:** the rule picks the model with the highest mean CV F2-score. F2 counts recall twice as much as precision, and the test set is not used to choose. `--deploy-model <name>` deploys another model instead; the rule winner and the hypothesis tests are still reported.
* **Hypothesis tests:** the better ensemble (Random Forest or XGBoost) is compared with the Logistic Regression baseline using:
  * the corrected resampled t-test on the CV folds (Nadeau and Bengio, 2003),
  * the exact McNemar test on the test set (Dietterich, 1998),
  * a bootstrap confidence interval for the difference in recall.
* **SVM probabilities:** these come from `CalibratedClassifierCV(SVC(), method="sigmoid", ensemble=False)`. scikit-learn 1.9 deprecates `SVC(probability=True)` and recommends this replacement. Both use Platt scaling.
* **Latency** is reported twice: one URL at a time including feature extraction (what the inspector does), and model-only in batch. The figures depend on the machine they were measured on.
* **All five models** are also saved in `outputs/models/compare/<model>/` for the Compare Models page.
* **Adversarial-evasion test (objective O8):** 2,000 phishing URLs from the test set are rewritten offline the way an attacker could (lure words removed, hyphens and digits removed, sub-domains dropped, look-alike digits, free hosting, URL shortener, a clean .com name) and each model's detection rate is measured before and after (`socguard/evasion.py`, `outputs/reports/evasion_host.*`).
* **Saved model:** XGBoost is saved with its own JSON format, because a pickled XGBoost model failed to load on Windows with Python 3.14 in the earlier build. Other models use joblib.

## Committed results (PhiUSIIL + Umbrella sub-domain hosts, run 2026-12-13)

`outputs/` contains a real run so the app works straight after cloning. The run used PhiUSIIL as the main dataset, because OpenPhish and Tranco could not be downloaded from the build environment, plus the legitimate sub-domain hosts described above. Training used a grouped subsample of 19,978 of the 219,749 training rows (`--max-train 20000`). All 54,938 hold-out rows were used for testing.

Host-name features (deployed scope), hold-out test set:

| Model | CV F2 | Test precision | Test recall | Test F1 | Test ROC-AUC |
|---|---|---|---|---|---|
| Logistic Regression | 0.612 | 0.895 | 0.551 | 0.682 | 0.797 |
| Decision Tree | 0.625 | 0.889 | 0.557 | 0.685 | 0.802 |
| Random Forest (F2 rule winner) | **0.649** | 0.846 | 0.592 | 0.696 | 0.820 |
| SVM (RBF) | 0.606 | 0.954 | 0.527 | 0.679 | 0.792 |
| **XGBoost (deployed)** | 0.643 | 0.869 | 0.586 | 0.700 | 0.822 |

Full-URL features: XGBoost has the best CV F2 (test recall 0.982, F1 0.989, ROC-AUC 0.997).

How to read this:

* The gap between host and full-URL scope is the dataset shortcut found by the audit, not real detection skill. The host-name result is the honest one.
* Host-scope recall is lower than in the PhiUSIIL-only run (0.68 for XGBoost) because "has a sub-domain" no longer gives the answer away. The test set now contains real company sub-domains.
* The pre-set rule (highest mean CV F2) picks Random Forest, but **XGBoost is deployed** (`python train_eval.py --deploy-model XGBoost`). Reasons: its CV F2 is within 0.006 of Random Forest's, it has the best test F1 and ROC-AUC, it flagged 13 rather than 27 of 52 real company sub-domains, its explanations are exact TreeSHAP values (Random Forest's are approximate) and it scores one URL in about 3 ms.
* In the CV t-tests, Random Forest beat the Logistic Regression baseline on recall (+0.045, one-sided p = 0.008) and ROC-AUC (p = 0.004), but not on F1 (p = 0.16). McNemar found no difference in overall test-set error rates (p = 0.48).

The full numbers are in `outputs/reports/`. The benchmark's single-URL latency for Random Forest (about 87 ms) was measured with `n_jobs=-1`; the app loads Random Forest with one thread (Compare Models page), which took about 17 to 21 ms per URL on the build machine.

## Threat-intel feeds (socguard/threat_intel.py, Threat Intelligence page)

The app can check URLs against local copies of public feeds, alongside the ML score.

* **Settings:** use the *Threat Intelligence* page to switch each feed on or off with its own toggle, edit their URLs, add your own, and see each feed's last update, entry count and last error. Settings are saved to `config/feeds.json`, and the feed data to `intel/intel.db`. Both stay on your machine and are git-ignored.
* **Defaults:** OpenPhish Community, Phishing.Database ACTIVE, Tranco Top Sites, and Cisco Umbrella (disabled). Off until switched on: Phishing.Database domains, URLhaus online URLs, Phishing Army and PhishTank verified online. Check each provider's terms of use before you enable a feed.
* **Offline fallback:** if your network blocks a feed, download the file in a browser and load it with *Load a downloaded file*.
* **Feed formats:** `lines` (one URL or domain per line), `rank_csv` (rank,domain lists such as Tranco and Umbrella), and `csv` (any CSV; name the URL column in the *column* field).
* **Command line:** `python -m socguard.threat_intel refresh` (or `refresh --force`, `status`, `livetest --n 1000`).
* **Verdict policy:**
  * A feed listing the exact URL makes the verdict phishing.
  * A feed listing the same host also makes it phishing, except on shared platforms and popular sites.
  * A match on the domain alone only adds a note.
  * If the domain is on a popular-sites list and the ML model says phishing, the verdict becomes *needs review*.
  * **Domain age:** if the ML model says phishing and the registered domain is at least 365 days old (RDAP), the verdict becomes *needs review* (decided by "ML + domain age"). Most phishing domains are days or weeks old, but an old domain can still be compromised, so a person decides. Free-hosting and shortener domains are excluded, because the platform's age says nothing about its tenants. Unknown age (lookup failed, TLD without RDAP, check switched off) changes nothing. Only flagged URLs are looked up, each registered domain once per batch (at most 200 per batch), cached for 7 days.
* **Live test:** the ML model alone scores fresh feed URLs against popular home pages, with domains used in training excluded. Feed matching is off during the test, so the feed is not tested against itself.

Live test on 2026-12-13 with the deployed XGBoost (1,000 Phishing.Database URLs against 1,000 Umbrella home pages, feeds downloaded on 2026-11-20, training domains excluded):

* Recall was 53.6% and precision 68.5%; the false-alarm rate on popular home pages was 24.6% (Random Forest: 53.5% and 23.3%).
* The earlier PhiUSIIL-only XGBoost (2026-11-20) had 64.3% recall and 29.5% false alarms on the same kind of test.

The model still does not transfer well to live data. Fewer false alarms came at the cost of recall, which is why the app combines it with feeds and the domain-age check.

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

## Privacy and safety controls

* **Privacy Guard:** tracking parameters are removed. Values that look like secrets (tokens, e-mail addresses, session IDs) are redacted, and so are user-info and fragments. This happens before a URL is shown, logged or exported. The raw URL is never stored.
* **No live links:** URLs are shown as plain text (or defanged, if you choose that in the sidebar), never as clickable links. The IOC JSON and the Markdown report are always defanged.
* **Analyst pivots** (Netcraft, CheckPhish) open an external site and send the root domain only.
* **Domain-age check** is on by default: when the model flags a URL, only its registered domain is sent to the public RDAP service (`rdap.org`, which forwards to the registry). The suspicious site itself is never contacted. Switch it off in the sidebar for sensitive investigations.
* **Host lookups** (DNS A/MX, shown as context) are off by default. When on, only the root domain goes to RDAP and DNS.
* **Custom HTML** in `ui/components.py` is escaped, and Streamlit sanitises it again. The details are in `docs/UI_AUDIT.md`.

## Browser extension (browser_extension/, serve.py)

The SOC-Lite Phishing Guard extension asks the running app about each page you open and shows a warning page before a flagged site loads. It uses the app's own port (8501) through `serve.py`, sends addresses only to 127.0.0.1, and needs the access token shown on the *Threat Intelligence* page. By default it warns on threat-feed matches and ML scores of 0.90 or more (red badge and warning page); suspicious pages get an amber badge. *Analyze in SOC-Lite* opens Test a URL with the full analysis for the current page. Install steps, the warning policy and its limits are in [docs/BROWSER_EXTENSION.md](docs/BROWSER_EXTENSION.md).

## External reputation services (socguard/external_intel.py)

Optional online checks next to the ML score: VirusTotal, Google Safe Browsing, URLhaus, AbuseIPDB and PhishTank. Each is off until you switch it on and add your own key on the *Threat Intelligence* page. They run for single-URL inspections only, send the root domain by default, and appear as a fourth card in the URL report. The full list of free and key-based sources, what each one sends, and the decision policy are in [docs/THREAT_INTEL.md](docs/THREAT_INTEL.md).

## Things to verify (not tested from the build environment)

- The external service endpoints, the new free feed URLs (URLhaus, Phishing Army, PhishTank) and the sign-up pages were written from the providers' public documentation and could not be reached from the build environment. Test each with *Save and test* or *Download now*.

- `streamlit.testing` (used in `test_step2.py`) is newer Streamlit API. If that one test fails after a Streamlit upgrade, check the Streamlit docs.
- The RDAP lookup (`https://rdap.org/domain/<name>`) and the Netcraft pivot URL format could not be reached from the build environment's network. Check both on your own connection before the demo.
- The CheckPhish pivot links to the site's home page, because no URL format that pre-fills a domain could be confirmed.
- Tests passed on Linux with Python 3.13 and 3.14. On Windows with Python 3.14, the earlier 42-test version passed. The current 66 tests, `run.bat` and the redesigned UI have not been run on Windows yet.
