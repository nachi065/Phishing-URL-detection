# Threat intelligence sources

The app combines the ML score with two kinds of outside evidence. Both are set up on the
**Threat Intelligence** page, where every source has its own on/off switch.

| Source | Access | What it covers | What the app sends | Checked from the build environment |
|---|---|---|---|---|
| OpenPhish Community | Free, no key | Phishing URLs | Nothing (list is downloaded) | Blocked, not verified |
| Phishing.Database ACTIVE (links) | Free, no key | Phishing URLs | Nothing | Reachable 2026-11-20 |
| Phishing.Database ACTIVE (domains) | Free, no key | Phishing domains | Nothing | Reachable 2026-11-20 |
| URLhaus online URLs | Free, no key | Malware-distribution URLs | Nothing | Blocked, not verified |
| Phishing Army blocklist | Free, no key | Phishing domains | Nothing | Blocked, not verified |
| PhishTank verified online | Free, no key (rate-limited) | Verified phishing URLs | Nothing | Blocked, not verified |
| Tranco Top Sites | Free, no key | Popular domains (reduces false alarms) | Nothing | Blocked, not verified |
| Cisco Umbrella Top 1M | Free, no key | Popular domains (reduces false alarms) | Nothing | Reachable 2026-11-20 |
| VirusTotal | API key (free account) | About 70 vendors' verdicts on a domain, URL or IP | Root domain (URL optional) | Not verified |
| Google Safe Browsing | API key (Google Cloud project) | Google's phishing, malware and unwanted-software lists | Root domain (URL optional) | Not verified |
| URLhaus API | Auth-Key (free abuse.ch account) | Malware hosts and URLs | Root domain (URL optional) | Not verified |
| AbuseIPDB | API key (free account) | Abuse reports for an IP | The IP, only when the host is an IP | Not verified |
| PhishTank API | Application key optional | Verified phishing URLs | Privacy-stripped URL (needs it) | Not verified |

"Not verified" means the build environment's network blocked the host, so the URL or API
format was written from the provider's public documentation as known at build time.
Check each one on your own connection, and read each provider's terms of use (most free
tiers are for non-commercial use, which fits a university project).

## How the switches behave

* **Free feed switched on:** the latest list is downloaded at once and matched offline from
  then on. *Update all that are due* refreshes it on its schedule.
* **API service switched on:** the card opens and shows what the service needs (key name,
  where to get it, limits), a password field for the key, and for some services a choice
  between sending the root domain (default) or the privacy-stripped URL. *Save and test*
  stores the key and runs one lookup of `example.com` (AbuseIPDB: `8.8.8.8`) to confirm the
  key works.
* **Where keys live:** `config/external_intel.json` on your computer, in plain text. The file
  is git-ignored. A key can instead come from an environment variable, which keeps it out of
  the file: `SOCLITE_VIRUSTOTAL_KEY`, `SOCLITE_SAFEBROWSING_KEY`, `SOCLITE_URLHAUS_KEY`,
  `SOCLITE_ABUSEIPDB_KEY`, `SOCLITE_PHISHTANK_KEY`.

## How the results are used

* API services are called only for single-URL inspections in Hybrid mode, never for batch
  scans. Answers are cached for 24 hours. A timeout or error never stops the analysis; the
  service is shown as "Error".
* The URL report shows four cards: ML score, local feeds, external reputation, final decision.
* Decision policy (rule-based, not an average): a service reporting *malicious* makes the
  verdict phishing (decided by "External reputation service"); a *suspicious* report turns a
  benign ML verdict into *needs review*. External evidence never lowers a verdict.
* VirusTotal counts as malicious when at least 3 engines say malicious (a project choice, set
  in `VT_MALICIOUS_MIN`). AbuseIPDB: confidence 75% or more is malicious, 25% or more suspicious.
