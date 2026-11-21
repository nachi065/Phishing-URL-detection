import { analyzeInApp, health, hostOf, isTrusted, settings } from "./common.js";

const $ = (id) => document.getElementById(id);
const VERDICT = { phishing: ["Phishing", "--phish"], review: ["Needs review", "--review"], benign: ["Looks safe", "--benign"] };

function badge(el, text, tone) { el.textContent = text; el.style.setProperty("--tone", `var(${tone})`); }

(async () => {
  const s = await settings();
  $("paused").checked = s.paused;
  const st = (await chrome.storage.local.get({ stats: { checked: 0, warned: 0 } })).stats;
  $("stats").textContent = `${st.checked} checked, ${st.warned} warned`;
  const h = s.token ? await health(s.token) : null;
  if (!s.token) { badge($("conn"), "set up", "--review"); $("connText").textContent = "Paste the access token in Settings."; }
  else if (!h) { badge($("conn"), "offline", "--stale"); $("connText").textContent = "SOC-Lite app not running. Start it with run.bat. Browsing is not blocked meanwhile."; }
  else if (!h.token_ok) { badge($("conn"), "wrong token", "--phish"); $("connText").textContent = "The token in Settings does not match the app."; }
  else { badge($("conn"), "connected", "--benign"); $("connText").textContent = `Model: ${h.model}. Checks run on this computer only.`; }

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const host = hostOf(tab?.url || "");
  $("tabHost").textContent = host || "-";
  const last = (await chrome.storage.session.get("last_" + tab?.id))["last_" + tab?.id];
  if (host && isTrusted(host, s.trusted)) {
    badge($("tabVerdict"), "Trusted by you", "--accent");
    $("untrust").hidden = false;
  } else if (last && hostOf(last.url) === host && last.result?.checked) {
    const [t, tone] = VERDICT[last.result.verdict] || ["Unknown", "--stale"];
    badge($("tabVerdict"), t, tone);
    $("tabReason").textContent = `${(last.result.probability * 100).toFixed(1)}% ML score. ${last.result.reason || ""}`;
    if (last.result.verdict !== "benign") $("analyze").classList.add("primary");
  } else if (last?.result && !last.result.checked) {
    $("tabReason").textContent = last.result.reason || "";
  }

  // Any web page can be sent to the app for the full analysis; highlighted when suspicious.
  if (h?.token_ok && /^https?:/i.test(tab?.url || "")) {
    $("analyze").hidden = false;
    $("analyze").addEventListener("click", async () => {
      const r = await analyzeInApp(tab.url, s.token);
      if (r.error) $("analyzeMsg").textContent = "Could not hand over the URL (" + r.error + ").";
      else window.close();
    });
  }

  $("paused").addEventListener("change", (e) => chrome.storage.local.set({ paused: e.target.checked }));
  $("opts").addEventListener("click", () => chrome.runtime.openOptionsPage());
  $("untrust").addEventListener("click", async () => {
    const trusted = s.trusted.filter((d) => !(host === d || host.endsWith("." + d)));
    await chrome.storage.local.set({ trusted });
    window.close();
  });
})();
