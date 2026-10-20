(function () {
  "use strict";
  const $ = (s, el = document) => el.querySelector(s);
  const form = $("#check-form");
  const input = $("#url");
  const btn = $("#check-btn");
  const stage = $("#stage");
  const modelSel = $("#model");
  const trusted = $("#use-trusted");
  const SAFE = window.PG.safeBelow, PHISH = window.PG.phishingFrom;
  let seq = 0;

  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
  const icon = (id) => `<svg aria-hidden="true"><use href="#i-${id}"/></svg>`;
  const pctTxt = (p) => {
    const v = p * 100;
    return v < 0.1 ? "<0.1%" : v > 99.9 ? ">99.9%" : v.toFixed(1) + "%";
  };
  const band = (p) => (p >= PHISH ? "bad" : p >= SAFE ? "warn" : "ok");
  const bandColor = {ok: "var(--safe)", warn: "var(--warn)", bad: "var(--bad)"};

  const VERDICT = {
    legitimate: {title: "Looks legitimate", cls: "ok", icon: "ok"},
    suspicious: {title: "Be careful with this link", cls: "warn", icon: "warn"},
    phishing: {title: "Likely phishing", cls: "bad", icon: "bad"},
  };
  const DECIDED = {trusted: "Trusted-sites list", rule: "Link-shortener rule", model: "Machine-learning model"};

  // ------------------------------------------------------------ anatomy
  function anatomyHTML(parts) {
    return parts.map((a, i) => {
      const long = a.role === "path" && a.text.length > 28;
      const text = a.role === "path" && a.text.length > 90 ? a.text.slice(0, 88) + "…" : a.text;
      return `<span class="seg ${a.tone} ${a.role === "domain" ? "domain" : ""} ${long ? "long" : ""}" style="--i:${i}">
        <span class="t" title="${esc(a.text)}">${esc(text)}</span>
        <span class="rule"></span>
        <span class="lab"><b>${esc(a.label)}</b>${a.note ? esc(a.note) : ""}</span>
      </span>`;
    }).join("");
  }

  // Teaching example shown before the first check (not a real site).
  const lesson = $("#lesson-anatomy");
  if (lesson) {
    lesson.innerHTML = anatomyHTML([
      {text: "https://", label: "protocol", tone: "plain", note: ""},
      {text: "paypal.com.", label: "sub-domain", tone: "bad", note: "anyone can type a brand here"},
      {text: "secure-check.xyz", label: "registered domain", tone: "key", role: "domain", note: "the real owner"},
      {text: "/login", label: "path", tone: "plain", note: "page on that site"},
    ]);
  }

  // ------------------------------------------------------------ requests
  async function post(path, body) {
    const res = await fetch(path, {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body),
    });
    let data;
    try { data = await res.json(); } catch (e) { data = {error: "The server sent a reply PhishGuard could not read."}; }
    if (!res.ok && !data.error) data.error = `The check failed (error ${res.status}).`;
    return data;
  }

  function options() {
    return {model: modelSel.value, use_trusted: trusted.checked};
  }

  function setBusy(b) {
    btn.disabled = b;
    btn.innerHTML = b ? `<span class="spinner" aria-hidden="true"></span>Checking` : "Check link";
  }

  async function check(url, opts = {}) {
    url = (url || "").trim();
    if (!url) {
      renderError("Paste a web address first.", "For example https://www.example.com or example.com/login.");
      input.focus();
      return;
    }
    const mine = ++seq;
    setBusy(true);
    if (!opts.quiet) stage.innerHTML = `<div class="skel" aria-hidden="true"><div class="bar1"></div><div class="rows"><i></i><i></i><i></i></div></div>`;
    try {
      const data = await post("/api/check", Object.assign({url}, options()));
      if (mine !== seq) return;            // a newer check replaced this one
      if (data.error) renderError("That is not a web address PhishGuard can read.", data.error);
      else render(data, !opts.quiet);
    } catch (e) {
      if (mine === seq) renderError("PhishGuard is not responding.", "Check that the black PhishGuard window is still open, then try again.");
    } finally {
      if (mine === seq) setBusy(false);
    }
  }

  function renderError(title, msg) {
    stage.innerHTML = `<article class="result"><div class="verdict err">${icon("warn")}
      <div><h2>${esc(title)}</h2><p>${esc(msg)}</p></div></div></article>`;
  }

  // ------------------------------------------------------------ result
  function reasonText(r) {
    const s = pctTxt(r.phishing_probability);
    if (r.decided_by === "trusted") return `${r.trusted_reason} The model's own score is shown below for comparison.`;
    if (r.decided_by === "rule") return `Shortened links hide where they really go. Only open it if you trust the sender. The model scored the shortener itself at ${s}.`;
    if (r.verdict === "phishing") return `${r.model_label} rates this address ${s} likely to be phishing. Do not enter passwords, card numbers or OTPs on this site.`;
    if (r.verdict === "suspicious") return `${r.model_label} is unsure (${s}). Do not enter passwords or payment details unless you can confirm the site some other way.`;
    let t = `${r.model_label} gives this address a low phishing score (${s}).`;
    if (r.trusted_reason) t += " " + r.trusted_reason;
    return t;
  }

  function render(r, animate) {
    const v = VERDICT[r.verdict];
    const p = r.phishing_probability;
    const z1 = SAFE * 100, z2 = (PHISH - SAFE) * 100;
    const at = Math.min(98.5, Math.max(1.5, p * 100));

    const models = (r.all_models || []).map((m, i) => {
      const b = band(m.probability);
      return `<button type="button" class="mrow ${m.model === r.model ? "sel" : ""}" data-model="${esc(m.model)}"
          style="--i:${i};--w:${Math.max(1.5, m.probability * 100)}%;--c:${bandColor[b]};--z1:${z1}%;--z2:${z2}%"
          aria-label="${esc(m.label)}: ${pctTxt(m.probability)} phishing. Select this model.">
        <span class="nm">${esc(m.label.split(" (")[0])}</span>
        <span class="bar"><i></i></span>
        <span class="v">${pctTxt(m.probability)}</span>
      </button>`;
    }).join("");
    const agree = (r.all_models || []).filter((m) => band(m.probability) === band(p)).length;

    const signals = r.indicators.length ? r.indicators.map((i) =>
      `<li class="${i.level}">${icon({bad: "bad", warn: "warn", good: "ok", info: "info"}[i.level])}<span>${esc(i.text)}</span></li>`).join("")
      : `<li class="info">${icon("info")}<span>Nothing in the address itself stands out.</span></li>`;

    let drivers = "";
    if (r.contributions && r.contributions.length) {
      const max = Math.max(...r.contributions.map((c) => c.strength));
      drivers = `<div class="drivers">${r.contributions.map((c) => {
        const w = Math.max(4, (c.strength / max) * 100) + "%";
        const ph = c.direction === "phishing";
        return `<div class="drv"><div class="lbl"><b>${esc(c.feature)}</b><span>${esc(c.value)}</span></div>
          <div class="half l">${ph ? "" : `<i style="--w:${w}"></i>`}</div><div class="half r">${ph ? `<i style="--w:${w}"></i>` : ""}</div></div>`;
      }).join("")}</div><div class="drv-axis"><span>pushes toward legitimate</span><span>pushes toward phishing</span></div>`;
    } else {
      drivers = `<p class="muted small">Per-feature explanations come from XGBoost. Pick XGBoost in the model menu to see them.</p>`;
    }

    stage.innerHTML = `<article class="result ${animate ? "anim" : ""}">
      <header class="verdict ${v.cls}">${icon(v.icon)}
        <div><h2>${v.title}</h2><p>${esc(reasonText(r))}</p>
        <span class="by">Decided by: ${DECIDED[r.decided_by]}</span></div>
      </header>

      <section class="section">
        <div class="section-head"><h3>Anatomy of this address</h3><p>The underlined domain decides who owns the site.</p></div>
        <div class="anatomy">${anatomyHTML(r.anatomy)}</div>
      </section>

      <div class="cols">
        <section class="section">
          <div class="section-head"><h3>Phishing score</h3><p>${esc(r.model_label.split(" (")[0])}</p></div>
          <div class="track-wrap">
            <div class="track" style="--z1:${z1}%;--z2:${z2}%;--at:${at}%" role="img" aria-label="Phishing score ${pctTxt(p)}">
              <i></i><i></i><i></i><span class="pin"></span>
            </div>
            <div class="track-scale"><span>Legitimate</span><span>Suspicious</span><span>Phishing</span></div>
          </div>
          <p class="score-line"><strong>${pctTxt(p)}</strong> chance of phishing, according to the model.</p>
        </section>
        <section class="section">
          <div class="section-head"><h3>All five models</h3><p>${agree} of ${(r.all_models || []).length} agree</p></div>
          <div class="models">${models}</div>
        </section>
      </div>

      <div class="cols">
        <section class="section">
          <div class="section-head"><h3>What stands out</h3></div>
          <ul class="signals">${signals}</ul>
        </section>
        <section class="section">
          <div class="section-head"><h3>What moved the score</h3><p>XGBoost feature contributions</p></div>
          ${drivers}
        </section>
      </div>
      <footer class="result-meta"><span>Owner domain: <b>${esc(r.registered_domain)}</b></span><span>Checked in ${r.elapsed_ms.toFixed(0)} ms. A URL check can be wrong, so stay careful with links you did not expect.</span></footer>
    </article>`;

    stage.querySelectorAll(".mrow").forEach((b) => b.addEventListener("click", () => {
      modelSel.value = b.dataset.model;
      check(input.value, {quiet: true});
    }));
    if (animate && window.matchMedia("(min-width: 900px)").matches) {
      const top = stage.getBoundingClientRect().top;
      if (top > window.innerHeight * 0.6) stage.scrollIntoView({behavior: "smooth", block: "start"});
    }
  }

  // ------------------------------------------------------------ events
  form.addEventListener("submit", (e) => { e.preventDefault(); check(input.value); });
  document.querySelectorAll(".specimen").forEach((c) => c.addEventListener("click", () => {
    input.value = c.dataset.url;
    check(c.dataset.url);
  }));
  modelSel.addEventListener("change", () => { if (input.value.trim() && !$(".err", stage)) check(input.value, {quiet: true}); });
  trusted.addEventListener("change", () => { if (input.value.trim() && !$(".err", stage)) check(input.value, {quiet: true}); });

  // ------------------------------------------------------------ batch
  const bbtn = $("#batch-btn");
  bbtn.addEventListener("click", async () => {
    const box = $("#batch-out");
    const text = $("#batch").value;
    if (!text.trim()) { box.innerHTML = `<p class="error-text">Paste at least one address, one per line.</p>`; return; }
    bbtn.disabled = true; bbtn.textContent = "Checking…";
    try {
      const data = await post("/api/batch", Object.assign({urls: text}, options()));
      if (data.error) { box.innerHTML = `<p class="error-text">${esc(data.error)}</p>`; return; }
      const n = {legitimate: 0, suspicious: 0, phishing: 0, error: 0};
      const rows = data.results.map((r) => {
        if (r.error) { n.error++; return `<tr><td class="u">${esc(r.input)}</td><td colspan="3" class="error-text">${esc(r.error)}</td></tr>`; }
        n[r.verdict]++;
        const v = VERDICT[r.verdict];
        return `<tr><td class="u">${esc(r.input)}</td><td><span class="tag ${v.cls}">${esc(r.verdict)}</span></td>
          <td class="num">${pctTxt(r.phishing_probability)}</td><td class="small muted">${DECIDED[r.decided_by]}</td></tr>`;
      }).join("");
      box.innerHTML = `<div class="tally">
          <span class="tag bad">${n.phishing} phishing</span><span class="tag warn">${n.suspicious} suspicious</span>
          <span class="tag ok">${n.legitimate} legitimate</span>${n.error ? `<span class="tag neutral">${n.error} unreadable</span>` : ""}
          <span class="faint small">Model: ${esc(data.model_label)}</span></div>
        <div class="table-wrap"><table class="tbl"><thead><tr><th>Address</th><th>Verdict</th><th class="num">Score</th><th>Decided by</th></tr></thead><tbody>${rows}</tbody></table></div>`;
    } catch (e) {
      box.innerHTML = `<p class="error-text">PhishGuard is not responding. Check that its window is still open.</p>`;
    } finally {
      bbtn.disabled = false; bbtn.textContent = "Check all";
    }
  });
})();
