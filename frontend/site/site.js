/* Cataphract public site: pricing and capability lists rendered from GET /api/catalog, so the site can only claim
   what the product's catalog says is implemented. All catalog strings are escaped. */
(() => {
  "use strict";
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const $ = (s) => document.querySelector(s);
  const TIERS = ["free", "essential", "professional", "enterprise"];
  const DIV = { web: "Web security", cloud: "Cloud security", ai: "AI security" };
  const PROMISE = {
    free: "Discover common security issues.",
    essential: "Assess your application's foundational security.",
    professional: "Autonomously investigate, validate and help fix complex vulnerabilities.",
    enterprise: "Continuously assess and manage security across your entire stack.",
  };
  const LIMIT_LABEL = { web: "web apps", cloud: "AWS accounts", ai: "AI apps" };
  let cat = null;
  let annual = false;
  let tab = "web";

  const cap1 = (s) => s[0].toUpperCase() + s.slice(1);
  const interval = (m) => m == null ? "—" : m >= 10080 ? `${m / 10080} week${m > 10080 ? "s" : ""}` : m >= 1440 ? `${m / 1440} day${m > 1440 ? "s" : ""}`
    : m >= 60 ? `${m / 60} hour${m > 60 ? "s" : ""}` : `${m} min`;
  const inr = (v) => v == null ? null : "₹" + Math.round(v).toLocaleString("en-IN");
  const price = (monthly) => {
    if (monthly == null) return { main: "Custom", per: "talk to us" };
    if (monthly === 0) return { main: "₹0", per: "forever" };
    if (!annual) return { main: inr(monthly), per: "per month" };
    const m = monthly * (1 - cat.annual_discount);
    return { main: inr(m), per: `per month, billed yearly (${inr(m * 12)})` };
  };
  const capOk = (k) => (cat.capabilities[k] || {}).implemented;

  function tierCard(div, t) {
    const spec = cat.divisions[div][t];
    const prevCaps = new Set(t === "free" ? [] : cat.divisions[div][TIERS[TIERS.indexOf(t) - 1]].capabilities);
    const live = spec.capabilities.filter(capOk);
    const soon = spec.capabilities.filter((k) => !capOk(k));
    const L = spec.limits;
    const p = price(spec.price_inr_monthly);
    const cta = t === "free" ? '<a class="btn" href="/?signup=1">Start free</a>'
      : t === "professional" && cat.trial.enabled ? `<a class="btn primary" href="/?signup=1">Start ${esc(cat.trial.days)}-day trial</a>`
      : t === "enterprise" ? '<a class="btn" href="/contact">Talk to us</a>' : '<a class="btn" href="/?signup=1">Choose ' + esc(t[0].toUpperCase() + t.slice(1)) + "</a>";
    return `<div class="tier ${t === "professional" ? "featured" : ""}">
      <div class="name">${esc(t)}</div><div class="promise">${esc(PROMISE[t])}</div>
      <div class="price">${esc(p.main)}</div><div class="per">${esc(p.per)}</div>
      <div class="limits">${L.assets ?? "∞"} ${esc(LIMIT_LABEL[div])} · ${L.scans_per_month ?? "∞"} scans/mo<br>${L.credits_monthly ?? "∞"} credits/mo · ${L.history_days ?? "∞"}-day history</div>
      <ul>${t !== "free" ? `<li class="plus">Everything in ${esc(cap1(TIERS[TIERS.indexOf(t) - 1]))}, plus:</li>` : ""}
        ${live.filter((k) => !prevCaps.has(k)).map((k) => `<li title="${esc(cat.capabilities[k].detail)}">${esc(cat.capabilities[k].label)}</li>`).join("")}</ul>
      ${soon.length ? `<div class="soon">Not available yet: ${soon.map((k) => esc(cat.capabilities[k].label)).join(", ")}</div>` : ""}
      ${cta}</div>`;
  }

  function comparison(div) {
    const caps = Object.entries(cat.capabilities).filter(([, v]) => v.division === div);
    const row = ([k, v]) => `<tr class="${v.implemented ? "" : "soonrow"}"><td>${esc(v.label)}<small>${esc(v.implemented ? v.detail : "Not available yet")}</small></td>
      ${TIERS.map((t) => `<td class="c">${v.implemented && cat.divisions[div][t].capabilities.includes(k) ? "✓" : ""}</td>`).join("")}</tr>`;
    const lim = (key, label, fmt = (v) => v ?? "—") => `<tr><td>${esc(label)}</td>${TIERS.map((t) => `<td class="c mono" style="font-weight:600">${esc(fmt(cat.divisions[div][t].limits[key]))}</td>`).join("")}</tr>`;
    return `<table class="cmp"><thead><tr><th>${esc(DIV[div])}</th>${TIERS.map((t) => `<th style="text-align:center">${esc(t)}</th>`).join("")}</tr></thead><tbody>
      ${caps.map(row).join("")}${lim("assets", `Registered ${LIMIT_LABEL[div]}`)}${lim("scans_per_month", "Scans per month")}${lim("credits_monthly", "Usage credits per month")}
      ${lim("concurrent_scans", "Concurrent scans")}${div === "web" ? lim("monitor_min_interval_minutes", "Shortest monitoring interval", interval) : ""}${div === "ai" ? lim("ai_max_probes", "Probes per AI assessment") : ""}
      </tbody></table>`;
  }

  function bundles() {
    const t = (b, d) => `${DIV[d]} ${b.tiers[d] ? b.tiers[d][0].toUpperCase() + b.tiers[d].slice(1) : "Free"}`;
    return `<div class="tiers" style="border-top:1px solid var(--line-2)">${Object.entries(cat.bundles).map(([k, b]) => {
      const p = price(b.price_inr_monthly);
      return `<div class="tier ${k === "business" ? "featured" : ""}"><div class="name">${esc(b.name)}</div>
        <div class="price" style="margin-top:12px">${esc(p.main)}</div><div class="per">${esc(p.per)}</div>
        <ul style="margin-top:16px">${Object.keys(DIV).map((d) => `<li>${esc(t(b, d))}${(b.overrides || {})[d] ? " (limited)" : ""}</li>`).join("")}</ul>
        <a class="btn ${k === "business" ? "primary" : ""}" href="${b.custom ? "/contact" : "/?signup=1"}">${b.custom ? "Talk to us" : "Choose " + esc(b.name)}</a></div>`; }).join("")}</div>`;
  }

  function renderPricing() {
    const box = $("#pricing");
    if (!box) return;
    const body = tab === "bundles" ? bundles() : `<div class="tiers">${TIERS.map((t) => tierCard(tab, t)).join("")}</div>
      <h2 class="h3" style="margin:40px 0 14px">Compare ${esc(DIV[tab].toLowerCase())} plans</h2>${comparison(tab)}`;
    box.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap">
        <div class="toggle" role="group" aria-label="Billing period"><button aria-pressed="${!annual}" data-annual="0">Monthly</button>
          <button aria-pressed="${annual}" data-annual="1">Annual · save ${Math.round(cat.annual_discount * 100)}%</button></div>
        <span class="mono" style="font-size:13px;color:var(--muted)">Prices in INR, excluding taxes. Initial prices; they may change.</span></div>
      <div class="tabs" role="tablist">${[...Object.keys(DIV), "bundles"].map((k) => `<button role="tab" aria-selected="${tab === k}" data-tab="${k}">${esc(k === "bundles" ? "Bundles" : DIV[k])}</button>`).join("")}</div>
      ${body}`;
    const credits = $("#credits");
    if (credits) credits.innerHTML = `<table class="cmp"><thead><tr><th>Operation</th><th style="text-align:right">Credits</th></tr></thead><tbody>
      ${Object.entries(cat.credit_costs).map(([k, v]) => `<tr><td>${esc(cat.operations[k] || k)}</td><td class="mono" style="text-align:right">${esc(v)}</td></tr>`).join("")}</tbody></table>`;
    const addons = $("#addons");
    if (addons) addons.innerHTML = `<table class="cmp"><thead><tr><th>Add-on</th><th>Price</th><th>Delivery</th></tr></thead><tbody>
      ${Object.values(cat.addons).map((a) => `<tr><td>${esc(a.name)}</td><td class="mono">${a.price_inr_min == null ? "Custom" : a.price_inr_min === a.price_inr_max ? esc(inr(a.price_inr_min)) : `${esc(inr(a.price_inr_min))} – ${esc(inr(a.price_inr_max))}`}</td>
        <td>${a.human_delivered ? "Performed by security engineers" : "Instant"}</td></tr>`).join("")}</tbody></table>`;
    const tr = $("#trial-terms");
    if (tr) tr.textContent = `${cat.trial.days} days of every Professional capability and ${cat.trial.credits} usage credits. No card needed. When it ends you move to Free and keep all assets, scans and reports.`;
  }

  function renderDivision() {
    const box = $("[data-division]");
    if (!box) return;
    const div = box.dataset.division;
    box.innerHTML = comparison(div);
  }

  document.addEventListener("click", (e) => {
    const a = e.target.closest("[data-annual]"), t = e.target.closest("[data-tab]");
    if (a) { annual = a.dataset.annual === "1"; renderPricing(); }
    if (t) { tab = t.dataset.tab; renderPricing(); }
  });

  const form = $("#contact-form");
  if (form) form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(form);
    const out = $("#contact-msg");
    try {
      const r = await fetch("/api/contact", { method: "POST", headers: { "Content-Type": "application/json", "X-Cataphract-CSRF": "1" },
        body: JSON.stringify(Object.fromEntries(fd.entries())) });
      const j = await r.json();
      out.textContent = r.ok ? "Thanks. We received your message and will reply by e-mail." : (j.detail || "Could not send the message.");
      if (r.ok) form.reset();
    } catch (err) { out.textContent = "Could not send the message."; }
    out.hidden = false;
  });

  if ($("#pricing") || $("[data-division]")) {
    fetch("/api/catalog").then((r) => r.json()).then((c) => { cat = c; renderPricing(); renderDivision(); })
      .catch(() => { const b = $("#pricing") || $("[data-division]"); if (b) b.textContent = "Pricing could not be loaded. Please refresh."; });
  }
})();
