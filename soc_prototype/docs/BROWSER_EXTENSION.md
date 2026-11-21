# SOC-Lite Phishing Guard (browser extension)

The extension checks each page you open against the SOC-Lite app running on your own
computer, and shows a warning page before a flagged site loads.

![Warning page](extension_warning.png)

## How it works

1. You open a page. The extension catches the navigation before the page loads
   (`webNavigation.onBeforeNavigate`).
2. It sends the address to the app at `http://127.0.0.1:8501/api/soclite/check` with your
   access token. This is the app's own port: `serve.py` wraps `app.py` in `st.App`
   (Streamlit 1.67+) and adds two routes, so no second program is needed.
3. The app privacy-strips the URL, scores it with the deployed model, checks the local
   threat feeds and applies the hybrid policy (the same code as *Test a URL*). It never
   opens or downloads the page.
4. If the app says to warn, the extension replaces the tab with its warning page:
   **Leave this site**, **Continue once** (this session only) or **Trust this domain**.

The check runs in parallel with the page request, so a flagged page can start loading for
a fraction of a second before the warning replaces it. A browser extension cannot pause a
navigation while it waits for an answer from another program, so this is a limit of the
approach (Manifest V3 removed blocking web requests for ordinary extensions).

## Badges and "Analyze in SOC-Lite"

* **Red "!"**: confirmed phishing or malicious (threat-feed match, or ML score at or above
  the warning bar). The warning page is shown.
* **Amber "?"**: suspicious (needs review, or an ML phishing verdict below the warning
  bar). The page opens normally; the badge tells you to be careful.
* **Analyze in SOC-Lite** (on the warning page, and in the popup for any web page,
  highlighted when the tab is suspicious) hands the URL to the app and opens *Test a URL*
  with the full analysis already run: verdict, score separation, signals and the score
  breakdown, the same as a manual test.
  * The extension posts the URL to `/api/soclite/handoff` with the token and gets a
    one-time id that expires after 10 minutes. The app opens at
    `/test-url?scan=<id>`, so the URL never appears in the app's address bar and a web
    page cannot start an analysis (it has no token).
  * The app analyses the address as text; the page itself is not opened.

## When it warns

| Result from the app | Default |
|---|---|
| Threat-feed match (exact URL or host) | Red warning |
| ML phishing with a score at or above 0.90 | Red warning |
| ML phishing below 0.90, or *needs review* | No warning (optional amber caution page) |
| Benign, trusted domain, local or private address | No warning |

The ML-only bar is high on purpose: in the live test the model raised false alarms on
29.5% of popular domains, so warning at 0.50 would interrupt normal browsing too often.
Change it on the *Threat Intelligence* page, section *Browser extension*.

## Privacy and security

* Page addresses go only to 127.0.0.1. The online reputation services (VirusTotal and
  the others) are **not** used for browsing checks.
* Every request needs the access token from `config/browser_api.json` (created on first
  start, git-ignored). The app sends no CORS headers, so ordinary web pages cannot read
  its answers or send the token header.
* By default only flagged pages (phishing or needs review) go into the audit log, as
  privacy-stripped URLs with mode `browser`, so the log does not become a browsing
  history. *Log every checked page* changes this.
* If the app is not running, browsing is not blocked; the toolbar badge shows `off`.
* Streamlit listens on all network interfaces by default, so other devices on your
  network can reach port 8501. The token still protects the check route. To limit the
  app to this computer, start it with `--server.address 127.0.0.1`.

## Install (Chrome, Edge or Brave)

1. Start the app with `run.bat` (or `.venv\Scripts\python -m streamlit run serve.py`).
   Keep port 8501: the extension only has permission for that port.
2. Open `chrome://extensions` (Edge: `edge://extensions`), switch on **Developer mode**,
   click **Load unpacked** and choose the `soc_prototype\browser_extension` folder.
3. The settings page opens. Copy the access token from the app (*Threat Intelligence*,
   *Browser extension*), paste it and click **Save and test**. It should say *Connected*.
4. Pin the shield icon. The popup shows the connection, the verdict for the current tab,
   counters, and a *Pause checks* switch.

![Popup](extension_popup.png)

Firefox is not supported in this version (its Manifest V3 uses a different background
script format).

## Tested

* Loaded unpacked in the pre-installed Chromium (Playwright, new headless mode) against
  `serve.py`: a flagged address was replaced by the warning page, *Continue once* opened
  it without a second warning, and the popup and settings pages showed *Connected*. A
  suspicious result below the bar gave the amber "?" badge, a confirmed one the red "!",
  and *Analyze in SOC-Lite* opened *Test a URL* with the verdict already shown. The
  test address used the reserved `.invalid` domain, so no real site was contacted.
* Not yet tried in desktop Chrome or Edge on Windows.
