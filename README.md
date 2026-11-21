# AI-Based Phishing URL Detection: A Comparative Analysis of Machine Learning Models

Capstone project (DCA3202). The project trains and compares five machine-learning models (Logistic Regression, Decision Tree, Random Forest, SVM and XGBoost) on URL features, and serves the chosen model in a web app. The apps analyse the text of a URL only. They never open or fetch the website.

## Two apps in this repository

| Folder | App | Status |
|---|---|---|
| [`soc_prototype/`](soc_prototype/README.md) | **SOC-Lite Phishing URL Analyst** (Streamlit) | **Current build (November 2026).** Six pages: Dashboard, Test a URL, Batch Scanner, Scan History, Model Evaluation and Threat Intelligence. It has a leak-free domain-grouped benchmark with hypothesis tests, an exact per-URL score breakdown (TreeSHAP), threat-intel feeds, optional API reputation checks (VirusTotal, Safe Browsing, URLhaus, AbuseIPDB, PhishTank), a browser extension that warns before a flagged page opens, a privacy guard and a SQLite audit log. 64 offline tests. |
| repository root | **PhishGuard** (Flask) | First prototype (October 2026). It is kept for reference and documented below. |

### Start the current app (SOC-Lite)

You need Python 3.12 or newer. On Windows, open `soc_prototype` and double-click `run.bat`. Or, in Command Prompt:

```bat
cd soc_prototype
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m streamlit run serve.py
```

The app opens at http://localhost:8501. The trained model and benchmark results are committed, so no training is needed. Full instructions are in [`soc_prototype/README.md`](soc_prototype/README.md): updating an existing copy, a demo walkthrough, troubleshooting, method and results. The UI audit and design system are in [`soc_prototype/docs/UI_AUDIT.md`](soc_prototype/docs/UI_AUDIT.md).

### Note on the two result sets

The two apps were trained in separate runs with different pipelines, so their numbers differ:

* **PhishGuard** (19 Oct 2026): host-name XGBoost, F1 0.745 and ROC-AUC 0.879.
* **SOC-Lite** (20 Nov 2026): host-name XGBoost, test recall 0.681, F1 0.783 and ROC-AUC 0.855. It was trained on an 18,775-row grouped subsample and selected by CV F2.

Both runs show the same dataset shortcut: full-URL features score about 0.99 because every legitimate PhiUSIIL URL is a bare `https://www.` home page. Cite each number together with the app and run it came from.

---

# PhishGuard (first prototype, Flask)

Working prototype for the project *"AI-Based Phishing URL Detection: A Comparative Analysis of
Machine Learning Models"*. It trains and compares Logistic Regression, Decision Tree, Random
Forest, SVM and XGBoost, and serves the best model in a web app where you paste a URL and get a
verdict with a confidence score.

The trained models are already in `models/`, so the app starts in seconds and each check takes a
few milliseconds. It runs fully offline: no website is ever opened and no online service is called.

## How to run PhishGuard (demo)

You need **Python 3.12 or newer** (tested with 3.13). On Windows, install it from python.org and
tick "Add python.exe to PATH".

**Windows:** double-click `run.bat`.
**macOS / Linux:** run `./run.sh` in a terminal.

The first start creates a `.venv` folder and installs the packages (needs internet once, a few
minutes). After that it starts straight away and opens http://127.0.0.1:5000 in your browser.
Press Ctrl+C in the terminal window to stop it.

Manual alternative:

```
python -m venv .venv
.venv\Scripts\activate          (Windows)    |   source .venv/bin/activate   (macOS/Linux)
pip install -r requirements.txt
python app.py
```

### Demo script

1. **Check a link** page: click the example buttons. `https://www.google.com` and
   `https://github.com/pallets/flask` are passed by the trusted list; `https://www.onlinemanipal.com`
   is not on the list and the model itself scores it low; the `paypal.com.account-verify-secure.xyz`,
   `office365 ... web.app`, `sbi-kyc-update.online` and IP-address examples come back as phishing
   with reasons listed; the `bit.ly` link is shown as suspicious (link shorteners hide the destination).
2. Switch off **Trust well-known sites** to show the ML model's own score on the same URL.
3. Every result shows the address split into its parts (who really owns the site), the score, and all five models' scores side by side. Click a model's row to switch to it.
4. Open **Check a whole list** and paste several addresses.
5. **Model comparison** page: metrics table, ROC curves, confusion matrices, feature importance,
   timing, and the Experiment A vs B finding (below).
6. **History** page: every check is logged to a local SQLite database.

## What is in the folder

| Path | What it is |
|---|---|
| `app.py` | Flask web app (served by waitress) |
| `templates/`, `static/` | Web interface (fonts bundled in `static/fonts`, so it works offline) |
| `train.py` | Data preparation, tuning, training, evaluation, figures |
| `phishguard/features.py` | URL parsing and the two feature sets |
| `phishguard/detector.py` | Loads models, makes predictions, explanations |
| `phishguard/trusted.py` | Trusted-sites (allow-list) layer |
| `phishguard/lists.py` | Lure words, brand names, link shorteners, free hosting platforms |
| `models/` | Saved models (`*.joblib`), `meta.json`, `trusted_domains.txt` |
| `results/metrics.csv` | All metrics for both experiments |
| `results/figures/` | Charts for the report (ROC, confusion matrices, importance, timing) |
| `results/feature_importance.csv`, `results/sanity_check.csv`, `results/run_info.json` | Supporting tables |
| `tests/` | Hand-written sanity URLs and automated app tests |
| `data/` | The datasets used (see below) |

## Data

| Source | Use | Notes |
|---|---|---|
| PhiUSIIL Phishing URL dataset (Prasad & Chandra, UCI dataset 967) | Main labelled data: 235,795 URLs (134,850 legitimate, 100,945 phishing) | The UCI site was not reachable from the build environment, so the CSV was taken from the public GitHub mirror `elaaatif/DATA-MINING-PhiUSIIL-Phishing-URL`. It has 235,795 rows (134,850 legitimate, 100,945 phishing), the same counts the mirror quotes for the dataset; you may want to confirm the file against the UCI page when you can reach it. In this file `label = 1` means legitimate; the code converts it so that phishing is the positive class. |
| Cisco Umbrella top-1M list (`umbrella-top-1m.csv.zip`, downloaded 19 Oct 2026) | 25,000 real legitimate host names with sub-domains (e.g. `mail.google.com`), only from domains on the trusted list | Added because PhiUSIIL contains no legitimate URL with a sub-domain. |
| Top-10,000 domains, Alexa-based (`zer0h/top-1000000-domains` on GitHub) | Trusted-sites list | An older snapshot; see limitations. |

The synopsis planned OpenPhish (phishing) and Tranco (legitimate). Both sites, and the UCI site,
were blocked from the environment the app was built in, so the sources above were used. If you can
reach them, they can be added in `train.py`.

## Method (matches the synopsis)

* **Preprocessing:** malformed URLs removed, duplicates removed (by URL in Experiment A, by host
  in Experiment B), hosts with conflicting labels dropped.
* **Split:** 80/20 stratified split **grouped by registered domain**, so the same domain never
  appears in both training and test data (avoids leakage).
* **Class balance:** about 57% legitimate / 43% phishing, a mild imbalance, handled with class
  weighting (`class_weight="balanced"`). SMOTE was not needed.
* **Tuning:** randomised search with stratified, grouped 5-fold cross-validation, scored on F1,
  run on a 40,000-row sample of the training set for speed; the best settings are then refit on
  the full training set.
* **SVM:** a kernel SVM on ~200,000 rows is too slow for a laptop, so an RBF kernel is approximated
  with the Nystroem method followed by a linear SVM, with probability calibration.
* **Evaluation on the held-out test set:** accuracy, precision, recall, F1, ROC-AUC, confusion
  matrices, training time and time to check one URL.

### Two experiments, and why the app uses host features

* **Experiment A, full-URL features** (the synopsis list: URL length, dots, hyphens, digits, '@',
  IP host, sub-domain count, HTTPS, entropy, keywords, shorteners, path and query).
* **Experiment B, host-name features** (the same ideas measured on the host name only, plus brand
  and free-hosting checks). **This is the deployed model.**

Every legitimate URL in PhiUSIIL has the form `https://www.<domain>` with no path. A model that sees
the full URL can therefore score almost perfectly by learning "no https, no www or any path means
phishing", which fails on real links such as `https://github.com/pallets/flask`. Experiment A shows
the higher test score and the sanity check shows it failing on real URLs; Experiment B removes the
shortcut. This is a useful finding for the report's *Findings* and *Limitations* chapters.

## Results (training run of 19 Oct 2026, held-out test set)

Experiment B, host-name features, 48,808 test hosts (34.5% phishing). Phishing is the positive class.

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | Check 1 URL |
|---|---|---|---|---|---|---|
| Logistic Regression | 81.74% | 77.24% | 66.79% | 71.64% | 0.849 | 2.2 ms |
| Decision Tree | 82.01% | 78.16% | 66.46% | 71.84% | 0.851 | 1.8 ms |
| Random Forest | 83.07% | 78.25% | **70.58%** | 74.22% | 0.871 | 15.4 ms |
| SVM (RBF, Nystroem) | 84.50% | 89.44% | 62.48% | 73.57% | 0.873 | 4.9 ms |
| **XGBoost (deployed)** | **84.88%** | 89.33% | 63.84% | **74.46%** | **0.879** | 5.3 ms |

Experiment A, full-URL features, 47,073 test URLs: all five models score 99.8-99.83% accuracy and
F1 0.9975-0.9980, but they pass only 4-5 of 22 real legitimate URLs in the sanity check, because they
learned the dataset shortcut. Experiment B models pass 17-21 of 22 and catch 14-15 of 15 made-up
phishing URLs.

Recall by kind of phishing URL (XGBoost, Experiment B): IP-address hosts 100%, free hosting and
shorteners 100%, brand or lure word in the host 76.9%, other sub-domains 79.2%, plain-looking domains
27.1%. The last group is mostly hacked small-business sites whose host name looks normal; that is the
main reason overall recall is about 64%, and it is a real limit of URL-only detection.

XGBoost was deployed because it has the best F1 and ROC-AUC and the fewest false alarms (4.0%).
Random Forest catches the most phishing (recall 70.6%) at the cost of more false alarms (10.3%).
You can pick any model in the app.

Full tables: `results/metrics.csv` (also has scores on PhiUSIIL-only test rows),
`results/recall_by_phishing_type.csv`, `results/feature_importance.csv`, `results/sanity_check.csv`.
Figures for the report: `results/figures/`.

## Re-training

```
python train.py           # full run (about 15-30 minutes on a laptop)
python train.py --quick   # smaller search, a few minutes
```

This overwrites `models/` and `results/`. Restart the app afterwards.

## Tests

```
python -m pytest tests -q        (pip install pytest first)
```

## Limitations

* The deployed model only sees the host name, so a lure in the path of an ordinary-looking domain
  is not scored (the warnings list still points it out).
* Phishing pages hosted on trusted platforms (shared documents, forms) cannot be detected from the URL.
* The trusted list and datasets are snapshots and will age; phishing patterns drift over time.
* An attacker using a plain, normal-looking new domain can get a low score.
* Host-based features (WHOIS age, DNS) were not used, to keep the app fast and offline.
