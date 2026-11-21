// Shared helpers for the background worker, popup, options and warning pages.
// The SOC-Lite app (serve.py) answers on its own port, 8501 by default.
export const APP = "http://127.0.0.1:8501";
export const API = APP + "/api/soclite";

export async function settings() {
  const s = await chrome.storage.local.get({ token: "", paused: false, trusted: [] });
  return s;
}

export function hostOf(url) {
  try { return new URL(url).hostname.toLowerCase(); } catch { return ""; }
}

// True when host is the trusted domain or one of its subdomains.
export function isTrusted(host, trusted) {
  return trusted.some((d) => host === d || host.endsWith("." + d));
}

export async function checkUrl(url, token, timeoutMs = 4000) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const r = await fetch(API + "/check", {
      method: "POST", signal: ctl.signal,
      headers: { "Content-Type": "application/json", "X-SOCLite-Token": token },
      body: JSON.stringify({ url }),
    });
    if (r.status === 401) return { error: "token" };
    if (!r.ok) return { error: "http " + r.status };
    return await r.json();
  } catch (e) {
    return { error: "offline" };
  } finally {
    clearTimeout(t);
  }
}

// "Analyze in SOC-Lite": hand the URL to the app (token-protected) and open Test a URL
// with a one-time id. The app analyses the address as text; the page itself is not opened.
export async function analyzeInApp(url, token) {
  try {
    const r = await fetch(API + "/handoff", {
      method: "POST", headers: { "Content-Type": "application/json", "X-SOCLite-Token": token },
      body: JSON.stringify({ url }),
    });
    if (!r.ok) return { error: r.status === 401 ? "token" : "http " + r.status };
    const { path } = await r.json();
    await chrome.tabs.create({ url: APP + path });
    return { ok: true };
  } catch {
    return { error: "offline" };
  }
}

export async function health(token) {
  try {
    const r = await fetch(API + "/health", { headers: { "X-SOCLite-Token": token } });
    return await r.json();
  } catch {
    return null;
  }
}

// Red "!" = confirmed phishing/malicious (feed match or high ML score). Amber "?" = suspicious.
export async function setBadge(tabId, kind) {
  const red = kind === "red";
  await chrome.action.setBadgeText({ tabId, text: kind ? (red ? "!" : "?") : "" });
  if (!kind) return;
  await chrome.action.setBadgeBackgroundColor({ tabId, color: red ? "#d03b3b" : "#fab219" });
  await chrome.action.setBadgeTextColor?.({ tabId, color: red ? "#ffffff" : "#0b0b0b" });
}
