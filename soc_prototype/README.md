# SOC-Lite Phishing URL Analyst (Streamlit prototype)

DCA3202 capstone: *AI-Based Phishing URL Detection: A Comparative Analysis of Machine Learning Models*.

This folder is a new, self-contained codebase. The earlier Flask app in the repository root is left untouched.

**Build status:** step 1 of 2 is done (`sanitizer.py`, `features.py`, `data_pipeline.py`, tests). `train_eval.py` and `app.py` come in step 2.

## Folder structure

```
soc_prototype/
├── app.py                      # (step 2) Streamlit dashboard: Inspector, Batch scanner, Benchmark tabs
├── train_eval.py               # (step 2) 5-model benchmark, hypothesis test, 300-DPI charts
├── requirements.txt
├── pytest.ini
├── socguard/                   # the library the app and training script import
│   ├── sanitizer.py            # Zero-touch Privacy Guard: strip/redact, defang, safe pivots
│   ├── features.py             # 31 lexical features + optional RDAP/DNS host lookups
│   ├── data_pipeline.py        # loaders, cleaning, domain-grouped split, leakage/shortcut audits
│   └── lists.py                # curated keywords, brands, shorteners, hosting platforms
├── tests/
│   └── test_step1.py           # 27 offline tests
├── data/
│   ├── raw/                    # put openphish feed.txt, tranco.csv, PhiUSIIL CSV here (git-ignored)
│   └── processed/              # train.csv, test.csv, external_validation.csv, data_report.json
├── cache/host_lookup.json      # RDAP/DNS cache (created on first lookup)
├── outputs/
│   ├── charts/                 # (step 2) 300-DPI PNGs for the report
│   ├── models/                 # (step 2) winning model, scaler, feature schema
│   └── reports/                # (step 2) benchmark CSV/Markdown, hypothesis tests
└── audit_logs.db               # (step 2) SQLite scan log, created by the app
```

## Quick start (Windows PowerShell)

```powershell
cd soc_prototype
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python -m pytest                                  # 27 offline tests
python -m socguard.sanitizer                      # demo of the Privacy Guard
python -m socguard.features                       # prints the feature table + a demo
python -m socguard.data_pipeline --sample         # synthetic data -> data/processed/
```

With real data:

```powershell
# OpenPhish + Tranco as the main data, PhiUSIIL as external validation
python -m socguard.data_pipeline --openphish data/raw/feed.txt --tranco data/raw/tranco.csv --tranco-top 20000 --phiusiil data/raw/PhiUSIIL_Phishing_URL_Dataset.csv

# PhiUSIIL alone (if the live feeds are not available)
python -m socguard.data_pipeline --phiusiil data/raw/PhiUSIIL_Phishing_URL_Dataset.csv --phiusiil-as-main
```

The Cisco Umbrella list (`rank,domain`, zipped) can be passed to `--tranco` because it has the same layout. Check each source's terms of use before downloading.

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

- The RDAP lookup (`https://rdap.org/domain/<name>`) and the Netcraft pivot URL format could not be reached from the build environment's network. Check both on your own connection before the demo.
- The CheckPhish pivot links to the site's home page, because I could not confirm a URL format that pre-fills a domain.
- Tests passed on Linux with Python 3.13 and 3.14; Windows has not been tested yet.
