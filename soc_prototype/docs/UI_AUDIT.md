# UI/UX audit and redesign (2026-11-20)

Scope: the Streamlit SOC-Lite app in this folder. The older Flask app at the repository root was not changed.

## 1. Audit of the previous UI

| Area | Finding | Severity |
|---|---|---|
| Correctness | A defanged URL (`hxxp://...[.]xyz`) passed the sanitiser but crashed the model step with "Invalid IPv6 URL". The placeholder invited exactly that input. | High (bug) |
| Hierarchy | The verdict was a coloured alert box. The ML probability, the feed result and the final verdict were merged into one sentence, so it was unclear which source decided. | High |
| Score separation | No visible split between P_ML, threat-feed evidence and the fused decision. The fusion is rule-based, but nothing said so. | High |
| State | Clicking a download button re-ran the page and cleared the result. | Medium |
| Audit trail | Scan history lived in an expander on the batch page, with no filtering, selection or export. | Medium |
| Visual system | Default Streamlit theme, emoji page titles, red/green as the only verdict cue, default chart colours. | Medium |
| Model comparison | Raw CSV with "0.68 ± 0.08" strings, latency columns cut off, and no quick view of the best model per metric. | Medium |
| Mobile (390 px) | Five metrics stacked into one tall column, and the title was clipped under the top bar. | Medium |
| Console | Every page load logged telemetry fetch errors (blocked network). | Low |
| Safety | No XSS path found: Streamlit escapes markdown and the old app used no raw HTML. URLs were defanged in the tables, and the pivots sent only the root domain. Root domains in the dashboard table were not defanged. | Low |

## 2. What changed

* **Bug fix:** defanged input is refanged before scoring. A regression test covers it (`test_streamlit_app_runs`).
* **Verdict console (Test a URL):**
  * sample inputs (all shown defanged, analysed as text only)
  * a verdict banner with icon, text label, decision source and the defanged URL
  * three separate cards: 1) ML score P_ML with a threshold meter, 2) threat-feed evidence, 3) the final decision, which explains that the policy is rule-based and not an average
  * signal tiles for length, subdomains, entropy, `@`, IP, punycode, shortener, `//` redirect, risky TLD, lure words and brand misuse
  * a rule list and the Privacy Guard actions
  * tabs for the exact TreeSHAP breakdown, the feature vector, the URL structure, and pivots/exports
  * the result is kept in session state, so downloads no longer clear it
* **Scan History (new page):** filters (verdict, source, mode, domain, date), row selection with a detail panel, a copyable defanged indicator, and CSV/JSON export of the filtered rows.
* **Model Evaluation:**
  * KPI tiles for the best model per metric
  * a side-by-side table with in-cell bars
  * a dot plot of the test metrics (the models differ by hundredths, so bars from zero would hide the differences)
  * a latency bar chart and an interactive feature-importance chart
  * the 300-DPI report figures in tabs, and the last live-test result read from `live_test.json`
* **Threat Feeds:** health tiles, one card per feed (toggle, status badge, entries, last update, last error), update actions, and settings in an expander.
* **Sidebar:**
  * a scoring-mode switch (Hybrid or ML only), the threshold and host lookups
  * a compact card for the deployed model
  * pages grouped into "Operations" and "Model and intel"
* **Data binding:** every number comes from `outputs/reports`, the model bundle, the feed store or `audit_logs.db`. Nothing is hard-coded. The sample inputs are labelled as samples.

## 3. Design system

* `.streamlit/config.toml`: light and dark themes (the viewer picks System, Light or Dark in the ⋮ menu), Inter for UI text and JetBrains Mono for code, with system fallbacks. Telemetry and the developer Deploy button are off.
* `ui/tokens.css`: CSS custom properties.
  * Status colours: benign `#0ca30c`, review `#fab219`, phishing `#d03b3b`, feed `#6250d6`, stale `#898781`.
  * Accent `#256abf`, type scale, 4 px spacing grid, radii and elevation.
  * Surfaces, borders and muted text are mixed from the inherited text colour, so custom components follow both themes.
* `ui/components.py`: page header, KPI tiles, verdict banner, badges, meter, score cards, signal tiles, lists and key-value cards. Every dynamic value is HTML-escaped. URLs are never emitted as links.
* `ui/charts.py`: chart styling.
  * Colours come from a validated categorical order (a model keeps its colour across charts).
  * Status colours are used only for verdicts, always next to a text label.
  * Grid, axis and labels use neutral ink.

Measured contrast (WCAG 2.x formula):

| Pair | Ratio |
|---|---|
| Body text, light theme | 18.7:1 |
| Muted text, light theme | 6.8:1 |
| Body text, dark theme | 16.9:1 |
| Muted text, dark theme | 8.1:1 |
| Badge and banner text on its tint, either theme | 13:1 or higher |
| White on the primary button | 5.4:1 |

Status icons are decorative glyphs, always next to a text label. Their contrast against the icon fill is 3.35:1 or higher, which meets the 3:1 target for graphics.

## 4. Safety controls in the UI

* No submitted URL is fetched, rendered, or shown as a clickable link. A sidebar switch (*Show URLs as*) chooses plain text (default, real `https://` and dots, still not clickable) or the defanged form (`hxxp`, `[.]`) for tables, banners and history. Shared files (IOC JSON, Markdown report) are always defanged; the CSV exports carry both columns.
* Either way the URL shown is the privacy-stripped one (tokens and e-mail values redacted). The raw URL is never stored, so it cannot be shown later.
* The only external links are the analyst pivots (Netcraft, CheckPhish). They are labelled and send the root domain only.
* Custom HTML is escaped in `ui/components.py` and then sanitised again by Streamlit (DOMPurify). Inline SVG is stripped by that sanitiser, which is why the icons are Unicode glyphs.

## 5. Still to verify

* Keyboard-only use of the dataframe row selection and the pills. These are native Streamlit widgets; focus rings are styled, but a full screen-reader pass was not done.
* Fonts load from Google Fonts. Offline (for example in a viva room without internet) the app falls back to the system sans and monospace fonts, which is expected.
* `st.context.theme` is used to choose the chart colour steps. If the viewer switches the theme while the page is open, charts update on the next interaction.
* The Netcraft pivot URL format and the CheckPhish link have still not been checked (the build network blocks them).
