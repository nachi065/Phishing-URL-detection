// Shared helpers for the background worker, popup, options and warning pages.
// The SOC-Lite app (serve.py) answers on its own port, 8501 by default.
export const API = "http://127.0.0.1:8501/api/soclite";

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

export async function health(token) {
  try {
    const r = await fetch(API + "/health", { headers: { "X-SOCLite-Token": token } });
    return await r.json();
  } catch {
    return null;
  }
}
