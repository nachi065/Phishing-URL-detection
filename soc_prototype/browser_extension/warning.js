import { hostOf } from "./common.js";

const q = new URLSearchParams(location.search);
const url = q.get("u") || "";
const host = hostOf(url);
const dom = q.get("dom") || host;
const SOURCES = { ml: "ML model", feed: "Threat feed", "ml+feed": "ML model + popular-site list",
                  external: "External reputation service", "ml+external": "ML + external service" };

// textContent only: the address is shown as plain text, never as a link.
document.getElementById("url").textContent = q.get("safe") || url;
document.getElementById("dom").textContent = dom;
document.getElementById("reason").textContent = q.get("reason") || "Flagged by the model.";
const p = parseFloat(q.get("p"));
document.getElementById("score").textContent = Number.isFinite(p) ? (p * 100).toFixed(1) + "% phishing probability" : "n/a";
document.getElementById("src").textContent = SOURCES[q.get("src")] || q.get("src") || "ML model";
if (q.get("level") === "caution") {
  document.getElementById("banner").style.setProperty("--tone", "var(--review)");
  document.querySelector(".icon").textContent = "!";
  document.getElementById("title").textContent = "This page needs caution";
}

document.getElementById("leave").addEventListener("click", async () => {
  const tab = await chrome.tabs.getCurrent();
  await chrome.tabs.update(tab.id, { url: "chrome://newtab/" });
});
document.getElementById("once").addEventListener("click", async () => {
  const { allowOnce = [] } = await chrome.storage.session.get("allowOnce");
  if (!allowOnce.includes(host)) allowOnce.push(host);
  await chrome.storage.session.set({ allowOnce });
  location.replace(url);
});
document.getElementById("trust").addEventListener("click", async () => {
  const { trusted = [] } = await chrome.storage.local.get("trusted");
  if (!trusted.includes(dom)) trusted.push(dom);
  await chrome.storage.local.set({ trusted });
  location.replace(url);
});
