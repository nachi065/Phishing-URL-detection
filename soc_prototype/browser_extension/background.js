// Checks every top-level page you open with the SOC-Lite app on this computer and,
// if it should warn, replaces the tab with the extension's warning page. The URL text
// is sent only to 127.0.0.1 (your own computer). If the app is not running,
// browsing continues normally (fail open) and the badge shows "off".
import { checkUrl, hostOf, isTrusted, settings } from "./common.js";

const WARNING = chrome.runtime.getURL("warning.html");

async function allowedOnce(host) {
  const { allowOnce = [] } = await chrome.storage.session.get("allowOnce");
  return allowOnce.includes(host);
}

async function bump(key) {
  const s = await chrome.storage.local.get({ stats: { checked: 0, warned: 0 } });
  s.stats[key] += 1;
  await chrome.storage.local.set({ stats: s.stats });
}

chrome.webNavigation.onBeforeNavigate.addListener(async (d) => {
  if (d.frameId !== 0 || !/^https?:/i.test(d.url)) return;
  const s = await settings();
  if (s.paused || !s.token) return;
  const host = hostOf(d.url);
  if (!host || isTrusted(host, s.trusted) || (await allowedOnce(host))) return;
  const r = await checkUrl(d.url, s.token);
  if (r.error) {
    await chrome.action.setBadgeText({ tabId: d.tabId, text: "off" });
    await chrome.action.setBadgeBackgroundColor({ tabId: d.tabId, color: "#898781" });
    return;
  }
  if (r.checked) await bump("checked");
  await chrome.storage.session.set({ ["last_" + d.tabId]: { url: d.url, result: r } });
  if (r.warn) {
    await bump("warned");
    const q = new URLSearchParams({
      u: d.url, level: r.level || "block", reason: r.reason || "", p: String(r.probability ?? ""),
      src: r.source || "", dom: r.root_domain || host, safe: r.safe_url || "",
    });
    await chrome.tabs.update(d.tabId, { url: WARNING + "?" + q.toString() });
    await chrome.action.setBadgeText({ tabId: d.tabId, text: "!" });
    await chrome.action.setBadgeBackgroundColor({ tabId: d.tabId, color: "#d03b3b" });
  } else {
    await chrome.action.setBadgeText({ tabId: d.tabId, text: "" });
  }
});

chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove("last_" + tabId));

chrome.runtime.onInstalled.addListener(async (info) => {
  if (info.reason === "install") chrome.runtime.openOptionsPage();
});
