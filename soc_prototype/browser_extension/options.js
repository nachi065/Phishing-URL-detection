import { health, settings } from "./common.js";

const $ = (id) => document.getElementById(id);

async function render() {
  const s = await settings();
  $("token").value = s.token;
  $("trusted").textContent = s.trusted.length ? s.trusted.join(", ") : "none";
}

$("save").addEventListener("click", async () => {
  const token = $("token").value.trim();
  await chrome.storage.local.set({ token });
  $("status").textContent = "Testing...";
  const h = await health(token);
  $("status").textContent = !h ? "Saved, but the SOC-Lite app is not running on 127.0.0.1:8501 (start it with run.bat)."
    : h.token_ok ? `Connected. Model: ${h.model}.` : "The app is running but the token does not match.";
});
$("clear").addEventListener("click", async () => { await chrome.storage.local.set({ trusted: [] }); render(); });
render();
