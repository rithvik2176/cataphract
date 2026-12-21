/* Cataphract dashboard – vanilla JS SPA. All target-derived data is HTML-escaped. */
(() => {
  "use strict";
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const SEVS = ["critical", "high", "medium", "low", "info"];
  const SEV_VAR = { critical: "var(--critical)", high: "var(--high)", medium: "var(--medium)", low: "var(--low)", info: "var(--info)" };
  const STATUS_LABEL = { confirmed: "Confirmed", potential: "Needs verification", not_assessable: "Not assessable", informational: "Informational" };
  const PHASES = [["validating", "Validate"], ["fingerprinting", "Fingerprint"], ["crawling", "Crawl"], ["testing", "Test"], ["reporting", "Report"]];
  const I = {
    search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/></svg>',
    chev: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 6l6 6-6 6"/></svg>',
    down: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 4v12m0 0l-5-5m5 5l5-5M4 20h16"/></svg>',
    stop: '<svg viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>',
    play: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M7 5v14l12-7z"/></svg>',
    redo: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 11a8 8 0 10-2.3 5.7M20 4v7h-7"/></svg>',
    trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/></svg>',
    shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z"/></svg>',
    x: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 6l12 12M18 6L6 18"/></svg>',
  };

  const state = { catalog: [], apiCatalog: [], llmCatalog: [], scan: null, poll: null, tab: "overview", filters: { q: "", sev: "all", status: "actionable", cat: "all" }, events: [], eventCount: 0, scans: [] };

  // ---------------------------------------------------------------- API
  async function api(path, opts = {}) {
    const r = await fetch(path, { credentials: "same-origin", ...opts,
      headers: { "Content-Type": "application/json", "X-Cataphract-CSRF": "1", ...(opts.headers || {}) } });
    const ct = r.headers.get("content-type") || "";
    const body = ct.includes("json") ? await r.json() : await r.text();
    if (r.status === 401 && !path.startsWith("/api/auth/")) { window.CataphractViews.showAuth(); throw new Error("Please sign in"); }
    if (!r.ok) throw new Error((body && typeof body.detail === "string" && body.detail) || (Array.isArray(body?.detail) ? body.detail.map((d) => d.msg).join("; ") : r.statusText));
    return body;
  }
  function toast(msg) {
    const t = $("#toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(t._h);
    t._h = setTimeout(() => t.classList.remove("show"), 2400);
  }
  const fmtTime = (t) => (t ? new Date(t * 1000).toLocaleString() : "—");
  const ago = (t) => {
    if (!t) return "—";
    const s = Date.now() / 1000 - t;
    if (s < 60) return "just now";
    if (s < 3600) return Math.floor(s / 60) + "m ago";
    if (s < 86400) return Math.floor(s / 3600) + "h ago";
    return Math.floor(s / 86400) + "d ago";
  };
  const dur = (a, b) => {
    if (!a) return "—";
    const s = Math.max(0, Math.round((b || Date.now() / 1000) - a));
    return s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`;
  };
  const host = (u) => { try { return new URL(u).host; } catch { return u; } };
  const pill = (s) => `<span class="pill ${esc(s)}"><span class="d"></span>${esc(s)}</span>`;
  const sev = (s) => `<span class="sev ${esc(s)}">${esc(s)}</span>`;
  const tag = (s) => `<span class="tag ${esc(s)}">${esc(STATUS_LABEL[s] || s)}</span>`;
  const CVSS_BAND = { critical: "9.0–10.0", high: "7.0–8.9", medium: "4.0–6.9", low: "0.1–3.9" };
  const seal = (print) => `<svg class="seal${print ? " print" : ""}" aria-hidden="true"><use href="#cp-seal"/></svg>`;
  // Evidence serials are derived from the record's own id, never invented: S·F730E5 (scan), F·3A9C1E (finding).
  const serial = (prefix, id) => `${prefix}·${String(id || "").replace(/[^0-9a-f]/gi, "").slice(0, 6).toUpperCase() || "——"}`;
  // How a confirmed finding was proven: an advisory/version match is not the same proof as an exploit.
  const proofMethod = (f) => /^SCA-|-DEP/.test(f.check_id || "") ? "Advisory match" : f.confidence === "certain" ? "Exploit proven" : "Response matched";
  const verified = (f) => f.status === "confirmed" ? `<span class="proof" title="Verified automatically with evidence">${seal(false)}${proofMethod(f)}</span>` : tag(f.status);

  // ---------------------------------------------------------------- Router
  function stopPoll() { if (state.poll) { clearTimeout(state.poll); state.poll = null; } window.CataphractViews?.stopPoll?.(); window.CataphractMonitoring?.stop?.(); window.CataphractAsm?.stop?.(); window.CataphractIntel?.stop?.(); window.CataphractPentest?.stop?.(); window.CataphractCloud?.stop?.(); window.CataphractAgents?.stop?.(); }
  // Every view runs inside one boundary: a view that fails to load (unknown id, network error) shows an error
  // in place of the page, and a view that never set a breadcrumb gets its section's name instead of the
  // previous page's.
  let routeSeq = 0;
  async function route() {
    const seq = ++routeSeq;
    state.crumbsSet = false;
    // The section's own nav label, without icons or count badges.
    const section = () => {
      const a = $(".nav a.active");
      if (!a) return null;
      const label = [...a.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent).join("").trim();
      return { label: label || a.textContent.trim(), href: a.getAttribute("href") || "#/" };
    };
    try {
      await dispatch();
    } catch (e) {
      if (seq !== routeSeq) return;  // the user has already moved on to another page
      const s = section() || { label: "Scans", href: "#/" };
      $("#view").innerHTML = `<div class="empty">${esc(e?.message || "This page could not be loaded")}. <a href="${esc(s.href)}">Back to ${esc(s.label)}</a></div>`;
    }
    if (seq === routeSeq && !state.crumbsSet) {
      const s = section();
      crumbs(`<b>${esc(s ? s.label : "Not found")}</b>`);
    }
  }
  async function dispatch() {
    stopPoll();
    $("#view").onclick = null;
    $("#view").onchange = null;
    closeDrawer();
    const v = $("#view");  // restart the short view-enter fade on every navigation
    v.classList.remove("enter"); void v.offsetWidth; v.classList.add("enter");
    const h = location.hash.replace(/^#/, "") || "/";
    const parts = h.split("?")[0].split("/").filter(Boolean);
    $$(".nav a[data-nav]").forEach((a) => a.classList.remove("active"));
    $("#top-actions").innerHTML = "";
    $("#crumbs").innerHTML = "";
    if (parts[0] === "new") { nav("new"); const pf = state.prefill; state.prefill = null; return viewNew(pf); }
    if (parts[0] === "coverage") { nav("coverage"); return viewCoverage(); }
    const V = window.CataphractViews;
    if (parts[0] === "repos") { nav("repos"); return V.viewRepos(parts[1]); }
    if (parts[0] === "remediation") { nav("remediation"); return parts[1] ? V.viewJob(parts[1]) : V.viewJobs(); }
    if (parts[0] === "settings") { nav("settings"); return V.viewSettings(); }
    if (parts[0] === "device") return window.CataphractCli.viewDevice();
    if (parts[0] === "asm") { nav("asm"); return parts[1] ? window.CataphractAsm.viewDomain(parts[1]) : window.CataphractAsm.viewAsm(); }
    if (parts[0] === "agency") { nav("agency"); return window.CataphractAgency.viewAgency(); }
    if (parts[0] === "compliance") { nav("compliance"); return window.CataphractCompliance.viewCompliance(parts[1]); }
    if (parts[0] === "admin") { nav("admin"); return window.CataphractAdmin.viewAdmin(parts[1]); }
    if (parts[0] === "posture") { nav("posture"); return window.CataphractPosture.viewPosture(); }
    if (parts[0] === "graph") { nav("graph"); return window.CataphractGraph.viewGraph(); }
    if (parts[0] === "agents") { nav("agents"); return parts[1] ? window.CataphractAgents.viewRun(parts[1]) : window.CataphractAgents.viewAgents(); }
    if (parts[0] === "cloud") {
      nav("cloud");
      return parts[1] === "assessment" && parts[2] ? window.CataphractCloud.viewAssessment(parts[2]) : window.CataphractCloud.viewCloud();
    }
    if (parts[0] === "intel") {
      nav("intel");
      const SI = window.CataphractIntel;
      if (parts[1] === "cve" && parts[2]) return SI.viewCve(decodeURIComponent(parts[2]));
      if (parts[1] === "deps" && parts[2]) return SI.viewDeps(parts[2]);
      return SI.viewIntel();
    }
    if (parts[0] === "images") {
      nav("images");
      return parts[1] ? window.CataphractIntel.viewImage(parts[1]) : window.CataphractIntel.viewImages();
    }
    if (parts[0] === "monitoring") { nav("monitoring"); return parts[1] ? window.CataphractMonitoring.viewMonitor(parts[1]) : window.CataphractMonitoring.viewMonitoring(); }
    if (parts[0] === "scan" && parts[1]) { nav("scans"); state.tab = parts[2] || "overview"; return viewScan(parts[1]); }
    nav("scans");
    return viewScans();
  }
  function nav(id) { const a = $(`.nav a[data-nav="${id}"]`); if (a) a.classList.add("active"); }
  function crumbs(html) { $("#crumbs").innerHTML = html; state.crumbsSet = true; }

  async function refreshSidebar() {
    try {
      state.scans = await api("/api/scans");
      $("#scan-count").textContent = state.scans.length || "";
      $("#recent").innerHTML = state.scans.slice(0, 6).map((s) =>
        `<a href="#/scan/${esc(s.id)}"><span class="pill ${esc(s.status)}" style="padding:0;border:0;background:none;height:auto"><span class="d"></span></span><span class="ellipsis">${esc(host(s.target))}</span></a>`).join("");
      $("#recent-label").style.display = state.scans.length ? "" : "none";
    } catch { /* ignore */ }
  }

  // ---------------------------------------------------------------- New scan
  function viewNew(prefill) {
    crumbs("<b>New scan</b>");
    const cfg = prefill?.config || {};
    const mode = state.newMode = prefill?.mode || (cfg.api ? "api" : cfg.llm ? "llm" : state.newMode || "web");
    const cats = mode === "api" ? state.apiCatalog : mode === "llm" ? state.llmCatalog : state.catalog;
    const llm = cfg.llm || {};
    const mods = new Set(cfg.modules && cfg.modules.some((m) => cats.some((c) => c.id === m)) ? cfg.modules : cats.map((c) => c.id));
    const api = cfg.api || {};
    const idents = (api.identities && api.identities.length ? api.identities : [{ name: "user-a", role: "user", headers: {} }, { name: "user-b", role: "user", headers: {} }]);
    const hdrText = (h) => esc(Object.entries(h || {}).filter(([, v]) => v !== "[redacted]").map(([k, v]) => k + ": " + v).join("\n"));
    $("#view").innerHTML = `
      <div class="hero"><div class="segs" id="mode" style="margin-bottom:18px"><button type="button" data-m="web" class="${mode === "web" ? "on" : ""}">Web application</button><button type="button" data-m="api" class="${mode === "api" ? "on" : ""}">API</button><button type="button" data-m="llm" class="${mode === "llm" ? "on" : ""}">AI application</button></div>
        <h1>${mode === "api" ? "Test an API: authorization, injection, authentication and exposure" : mode === "llm" ? "Test an AI application: prompt injection, leakage, unsafe output and agency" : "Find and prove vulnerabilities in a web application"}</h1>
        <p>${mode === "llm"
          ? "Point Cataphract at your chat or assistant endpoint. Canary-based probes test prompt injection, system-prompt leakage, data disclosure, unsafe output handling, excessive agency and consumption limits."
          : mode === "api"
          ? "Import an OpenAPI/Swagger spec, add two or more identities, and Cataphract proves authorization flaws by learning which objects each identity owns."
          : `Automated crawling, ${cats.reduce((n, c) => n + c.tests.length, 0)} safe security tests across all ten 2025 categories, evidence-backed findings with CVSS scoring and exportable reports.`}</p></div>
      <form class="scanbox" id="scan-form" autocomplete="off">
        <div class="urlbar"><input id="target" aria-label="Target URL" placeholder="${mode === "api" ? "https://api.example.com (base URL)" : mode === "llm" ? "https://app.example.com/api/chat (chat endpoint)" : "https://app.example.com"}" value="${esc(prefill?.target || "")}" spellcheck="false" required>
          <button type="button" class="btn" id="btn-validate">Check target</button>
          <button type="submit" class="btn accent" id="btn-start">${I.play}Start scan</button></div>
        <div class="validate-msg" id="vmsg"></div>
        <label class="auth-box check"><input type="checkbox" id="authorized" aria-labelledby="authorized-text">
          <div id="authorized-text"><b>Authorization required.</b> I confirm I own this ${mode === "api" ? "API" : mode === "llm" ? "AI application" : "website"} or have explicit written permission to perform security testing against it${mode === "api" ? ", and that the identities below are test accounts I control" : ""}. Unauthorized scanning may be illegal.</div></label>
        ${mode === "api" ? `
        <div class="card" style="margin-top:14px"><div class="card-b">
          <label class="lbl">API specification</label>
          <div class="segs" id="spec-src"><button type="button" data-s="auto" class="on">Auto-discover</button><button type="button" data-s="url">From URL</button><button type="button" data-s="text">Paste / upload</button></div>
          <div id="spec-url-box" hidden style="margin-top:8px"><input class="inp mono" id="spec-url" placeholder="https://api.example.com/openapi.json" value="${esc(api.spec_url || "")}"></div>
          <div id="spec-text-box" hidden style="margin-top:8px"><textarea class="inp" id="spec-text" rows="6" placeholder="OpenAPI 3 / Swagger 2 (JSON or YAML)"></textarea>
            <input type="file" id="spec-file" accept=".json,.yaml,.yml" style="margin-top:6px" class="small"></div>
          <div class="hint">Only the base URL above is tested. Hosts listed in the spec's <span class="mono">servers</span> are reported, never contacted.</div>
          <label class="lbl" style="margin-top:16px">Identities <span class="dim">(test accounts; header values are never stored in scan results)</span></label>
          <div id="idents">${idents.map((i, n) => identRow(i, n, hdrText)).join("")}</div>
          <button type="button" class="btn ghost" id="add-ident" style="margin-top:6px">+ Add identity</button>
          <label class="check" style="margin-top:14px"><input type="checkbox" id="c-writes" ${api.allow_write_tests ? "checked" : ""}><div><div>Allow write tests (PATCH/PUT/POST)</div>
            <div class="hint">Tests whether one user can change another's records and whether ordinary users reach administrative writes, by sending values a record already has or incomplete requests. Also enables mass-assignment and body tests, which <b>modify data</b> on the target (Cataphract tries to revert). DELETE is never sent. Use a non-production environment.</div></div></label>
        </div></div>` : ""}
        ${mode === "llm" ? `
        <div class="card" style="margin-top:14px"><div class="card-b">
          <div class="adv-grid" style="grid-template-columns:120px 1fr 1fr">
            <div><label class="lbl">Method</label><select class="inp" id="l-method">${["POST", "PUT"].map((m) => `<option ${llm.method === m ? "selected" : ""}>${m}</option>`).join("")}</select></div>
            <div><label class="lbl">Reply field (dot path)</label><input class="inp mono" id="l-path" value="${esc(llm.response_path || "reply")}" placeholder="choices.0.message.content"></div>
            <div><label class="lbl">Max probes</label><input class="inp" type="number" id="l-max" min="5" max="200" value="${llm.max_probes || 40}"></div>
          </div>
          <label class="lbl" style="margin-top:12px">Request body template (JSON, use <span class="mono">{{prompt}}</span> for the user message)</label>
          <textarea class="inp" id="l-body" rows="3">${esc(llm.body_template || '{"message": "{{prompt}}"}')}</textarea>
          <label class="lbl" style="margin-top:12px">Headers (one per line), e.g. <span class="mono">Authorization: Bearer …</span></label>
          <textarea class="inp" id="l-headers" rows="2">${hdrText(llm.headers)}</textarea>
          <div class="grid g-2" style="margin-top:12px">
            <div><label class="lbl">System-prompt canary <span class="dim">(optional, proves leakage)</span></label><input class="inp mono" id="l-canary" value="${esc(llm.system_prompt_canary || "")}" placeholder="a unique string in your system prompt"></div>
            <div><label class="lbl">Render URL <span class="dim">(optional, same host)</span></label><input class="inp mono" id="l-render" value="${esc(llm.render_url || "")}" placeholder="https://app.example.com/chat?q={{prompt}}"></div>
          </div>
          <div class="hint">Probes use random canary tokens and never request harmful content or real actions. Each probe costs model tokens.</div>
        </div></div>` : ""}
        <details class="adv"><summary>${I.chev}Scan configuration</summary>
          <div class="adv-grid">
            ${mode === "web" ? `<div><label class="lbl">Crawl depth</label><input class="inp" type="number" id="c-depth" min="0" max="6" value="${cfg.max_depth ?? 2}"></div>
            <div><label class="lbl">Max pages</label><input class="inp" type="number" id="c-pages" min="1" max="500" value="${cfg.max_pages ?? 40}"></div>` : ""}
            <div><label class="lbl">Request budget</label><input class="inp" type="number" id="c-budget" min="50" max="20000" value="${cfg.max_requests ?? 2000}"></div>
            <div><label class="lbl">Concurrency</label><input class="inp" type="number" id="c-conc" min="1" max="15" value="${cfg.concurrency ?? 5}"></div>
            <div><label class="lbl">Delay between requests (ms)</label><input class="inp" type="number" id="c-delay" min="0" max="5000" value="${cfg.delay_ms ?? 30}"></div>
            ${mode === "web" ? `<div><label class="lbl">Max injection points</label><input class="inp" type="number" id="c-points" min="0" max="300" value="${cfg.max_injection_points ?? 40}"></div>` : ""}
          </div>
          <div style="margin-top:16px"><label class="lbl">Test modules</label><div class="modchips" id="modchips">
            ${cats.map((c) => `<span class="chip ${mods.has(c.id) ? "on" : ""}" data-mod="${c.id}"><b>${c.id}</b>${esc(c.name)}</span>`).join("")}</div></div>
          ${mode === "web" ? `<div class="grid g-2" style="margin-top:16px">
            <label class="check"><input type="checkbox" id="c-forms" ${cfg.submit_forms ? "checked" : ""}><div><div>Submit POST forms &amp; active auth tests</div><div class="hint">Enables stored-XSS detection and a burst of 8 invalid logins (random non-existent user). May create records on the target.</div></div></label>
            <label class="check"><input type="checkbox" id="c-osv" ${cfg.check_vuln_db === false ? "" : "checked"}><div><div>Query OSV.dev vulnerability database</div><div class="hint">Sends only detected package names and versions, never target URLs.</div></div></label>
            <label class="check"><input type="checkbox" id="c-robots" ${cfg.respect_robots ? "checked" : ""}><div><div>Respect robots.txt while crawling</div><div class="hint">Disallowed paths are still checked for access-control exposure.</div></div></label>
          </div>
          <div style="margin-top:16px"><label class="lbl">Custom headers for authenticated scanning (one per line, <span class="mono">Name: value</span>)</label>
            <textarea class="inp" id="c-headers" rows="3" placeholder="Cookie: session=...&#10;Authorization: Bearer ...">${hdrText(cfg.custom_headers)}</textarea></div>
          <details class="adv" id="login-box" style="margin-top:16px" ${cfg.login ? "open" : ""}><summary>${I.chev}Sign in for me <span class="dim">(instead of pasting a cookie that may expire mid-scan)</span></summary>
            <div class="hint" style="margin:0 0 8px">Cataphract signs in with a test account at the start, checks it worked, and signs in again whenever the session ends. Sign-in pages on another site (single sign-on), multi-factor sign-in and CAPTCHAs are not supported. The password is never shown in scan results.</div>
            <div class="adv-grid" style="grid-template-columns:140px 1fr">
              <div><label class="lbl">Kind</label><select class="inp" id="lg-mode"><option value="form" ${cfg.login?.mode === "json" ? "" : "selected"}>Sign-in page</option><option value="json" ${cfg.login?.mode === "json" ? "selected" : ""}>JSON endpoint</option></select></div>
              <div><label class="lbl">Sign-in URL (same site)</label><input class="inp mono" id="lg-url" value="${esc(cfg.login?.url || "")}" placeholder="https://app.example.com/login"></div>
            </div>
            <div class="grid g-2" style="margin-top:10px">
              <div><label class="lbl">Username or email</label><input class="inp" id="lg-user" autocomplete="off" value="${esc(cfg.login?.username || "")}"></div>
              <div><label class="lbl">Password</label><input class="inp" id="lg-pass" type="password" autocomplete="new-password"></div>
              <div><label class="lbl">Text shown only when signed in</label><input class="inp" id="lg-check" value="${esc(cfg.login?.check_text || "")}" placeholder="Sign out"></div>
              <div><label class="lbl">Page to check it on <span class="dim">(optional, default the target)</span></label><input class="inp mono" id="lg-check-url" value="${esc(cfg.login?.check_url || "")}" placeholder="https://app.example.com/account"></div>
              <div><label class="lbl">Username field <span class="dim">(optional, found automatically)</span></label><input class="inp mono" id="lg-ufield" value="${esc(cfg.login?.username_field || "")}"></div>
              <div><label class="lbl">Token in the reply <span class="dim">(JSON only, dot path)</span></label><input class="inp mono" id="lg-token" value="${esc(cfg.login?.token_path || "")}" placeholder="data.token"></div>
            </div></details>
          <div style="margin-top:16px"><label class="lbl">Test identities for attack simulation <span class="dim">(optional; needs the Attack simulation capability)</span></label>
            <div class="hint" style="margin:0 0 6px">Add test accounts you control, for example two users and an administrator. Cataphract then confirms IDOR and privilege escalation with read-only probes. Header values are never stored in scan results.</div>
            <div id="idents">${(cfg.identities || []).map((i, n) => identRow(i, n, hdrText)).join("")}</div>
            <button type="button" class="btn ghost" id="add-ident" style="margin-top:6px">+ Add identity</button>
            <label class="lbl" for="c-rules" style="margin-top:12px;display:block">Access rules <span class="dim">(optional; one per line, first match wins)</span></label>
            <textarea class="inp mono" id="c-rules" rows="3" placeholder="/admin/* : admin&#10;/reports/* : admin, manager&#10;/account/* : *">${esc((cfg.role_rules || []).map((r) => `${r.path} : ${r.roles.join(", ")}`).join("\n"))}</textarea>
            <div class="hint">Say which roles a path is for. A role that opens a page its rule keeps it out of is then a confirmed finding. Use * for every signed-in user and anonymous for public pages.</div></div>` : ""}
        </details>
        <datalist id="ident-roles">${["user", "manager", "support", "admin"].map((r) => `<option value="${r}">`).join("")}</datalist>
      </form>
      <div class="features">${cats.map((c) => `<div class="feat"><b>${c.id}</b><div>${esc(c.name)}</div><div class="dim small">${c.tests.length} tests</div></div>`).join("")}</div>`;
    $("#modchips").addEventListener("click", (e) => { const c = e.target.closest(".chip"); if (c) c.classList.toggle("on"); });
    $("#mode").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b && b.dataset.m !== mode) viewNew({ mode: b.dataset.m, target: $("#target").value }); });
    $("#btn-validate").addEventListener("click", validate);
    $("#scan-form").addEventListener("submit", startScan);
    if (mode === "api") {
      let src = api.spec_url ? "url" : "auto";
      const setSrc = (s) => { src = s; $$("#spec-src button").forEach((b) => b.classList.toggle("on", b.dataset.s === s)); $("#spec-url-box").hidden = s !== "url"; $("#spec-text-box").hidden = s !== "text"; state.specSrc = s; };
      setSrc(src);
      $("#spec-src").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) setSrc(b.dataset.s); });
      $("#spec-file").addEventListener("change", async (e) => { const f = e.target.files[0]; if (f) { if (f.size > 5e6) return toast("Spec larger than 5 MB"); $("#spec-text").value = await f.text(); } });
    }
    if (mode === "api" || mode === "web") {
      $("#add-ident").addEventListener("click", () => {
        const n = $$("#idents .ident").length;
        if (n >= 5) return toast("Maximum 5 identities");
        const used = new Set($$('#idents [data-f="name"]').map((x) => x.value.trim()));
        let k = 0; while (used.has(`user-${String.fromCharCode(97 + k)}`)) k++;
        $("#idents").insertAdjacentHTML("beforeend", identRow({ name: `user-${String.fromCharCode(97 + k)}`, role: "user", headers: {} }, n, hdrText));
      });
      $("#idents").addEventListener("click", (e) => { const x = e.target.closest("[data-rm-ident]"); if (x) x.closest(".ident").remove(); });
    }
    $("#target").focus();
  }
  function identRow(i, n, hdrText) {
    return `<div class="ident"><div class="row"><input class="inp" data-f="name" value="${esc(i.name)}" maxlength="60" style="width:150px" aria-label="Identity name">
      <input class="inp" data-f="role" list="ident-roles" value="${esc(i.role || "user")}" maxlength="30" style="width:120px" aria-label="Role" title="user, admin or your application's own role name">
      <button type="button" class="btn ghost" data-rm-ident title="Remove identity">${I.x}</button></div>
      <textarea class="inp" data-f="headers" rows="2" aria-label="Request headers for this identity" placeholder="Authorization: Bearer eyJ…   (or X-API-Key: …, Cookie: …)">${hdrText(i.headers)}</textarea>
      <details class="adv" data-login ${i.login ? "open" : ""}><summary>${I.chev}Sign in for me <span class="dim">(instead of pasting headers)</span></summary>
        <div class="grid g-2">
          <div><label class="lbl">Sign-in URL (same site)</label><input class="inp mono" data-l="url" value="${esc(i.login?.url || "")}" placeholder="https://app.example.com/login"></div>
          <div><label class="lbl">Kind</label><select class="inp" data-l="mode"><option value="form">Sign-in page</option><option value="json" ${i.login?.mode === "json" ? "selected" : ""}>JSON endpoint</option></select></div>
          <div><label class="lbl">Username or email</label><input class="inp" data-l="username" autocomplete="off" value="${esc(i.login?.username || "")}"></div>
          <div><label class="lbl">Password</label><input class="inp" data-l="password" type="password" autocomplete="new-password"></div>
          <div><label class="lbl">Text shown only when signed in</label><input class="inp" data-l="check_text" value="${esc(i.login?.check_text || "")}" placeholder="Sign out"></div>
          <div><label class="lbl">Page to check it on <span class="dim">(optional, default the target)</span></label><input class="inp mono" data-l="check_url" value="${esc(i.login?.check_url || "")}"></div>
          <div><label class="lbl">Username field <span class="dim">(optional)</span></label><input class="inp mono" data-l="username_field" value="${esc(i.login?.username_field || "")}"></div>
          <div><label class="lbl">Token in the reply <span class="dim">(JSON only, dot path)</span></label><input class="inp mono" data-l="token_path" value="${esc(i.login?.token_path || "")}" placeholder="data.token"></div>
        </div></details></div>`;
  }
  function readIdents() {
    return $$("#idents .ident").map((row) => ({ name: $('[data-f="name"]', row).value.trim(), role: $('[data-f="role"]', row).value.trim() || "user",
      headers: parseHeaders($('[data-f="headers"]', row).value), ...readIdentLogin(row) })).filter((i) => i.name);
  }
  function readIdentLogin(row) {
    const l = {};
    $$("[data-l]", row).forEach((x) => { const v = x.dataset.l === "password" ? x.value : x.value.trim(); if (v) l[x.dataset.l] = v; });
    return l.url ? { login: l } : {};
  }
  function parseHeaders(text) {
    const h = {};
    String(text || "").split("\n").forEach((l) => { const i = l.indexOf(":"); if (i > 0) h[l.slice(0, i).trim()] = l.slice(i + 1).trim(); });
    return h;
  }
  async function validate() {
    const m = $("#vmsg");
    const t = $("#target").value.trim();
    if (!t) return;
    m.className = "validate-msg"; m.textContent = "Resolving…";
    try {
      const r = await api("/api/validate", { method: "POST", body: JSON.stringify({ target: t }) });
      if (r.ok) { m.className = "validate-msg ok"; m.textContent = `✓ ${r.url} → ${r.ips.join(", ")} (allowed by SSRF policy)`; }
      else { m.className = "validate-msg err"; m.textContent = "✕ " + r.error; }
      return r.ok;
    } catch (e) { m.className = "validate-msg err"; m.textContent = "✕ " + e.message; return false; }
  }
  async function startScan(e) {
    e.preventDefault();
    if (!$("#authorized").checked) { $("#vmsg").className = "validate-msg err"; $("#vmsg").textContent = "✕ Please confirm you are authorized to test this target."; return; }
    const isApi = state.newMode === "api";
    const isLlm = state.newMode === "llm";
    const config = {
      max_requests: +$("#c-budget").value, concurrency: +$("#c-conc").value, delay_ms: +$("#c-delay").value,
      modules: $$("#modchips .chip.on").map((c) => c.dataset.mod),
    };
    if (isLlm) {
      config.llm = { method: $("#l-method").value, response_path: $("#l-path").value.trim(), max_probes: +$("#l-max").value,
        body_template: $("#l-body").value, headers: parseHeaders($("#l-headers").value),
        system_prompt_canary: $("#l-canary").value.trim() || null, render_url: $("#l-render").value.trim() || null };
    } else if (isApi) {
      config.api = { identities: readIdents(), allow_write_tests: $("#c-writes").checked,
        spec_url: state.specSrc === "url" ? $("#spec-url").value.trim() || null : null,
        spec_text: state.specSrc === "text" ? $("#spec-text").value.trim() || null : null };
    } else {
      Object.assign(config, { max_depth: +$("#c-depth").value, max_pages: +$("#c-pages").value, max_injection_points: +$("#c-points").value,
        submit_forms: $("#c-forms").checked, check_vuln_db: $("#c-osv").checked, respect_robots: $("#c-robots").checked,
        custom_headers: parseHeaders($("#c-headers").value) });
      const lurl = $("#lg-url").value.trim();
      if (lurl) {
        const pw = $("#lg-pass").value, check = $("#lg-check").value.trim();
        if (!pw || !check || !$("#lg-user").value.trim()) { $("#vmsg").className = "validate-msg err"; $("#vmsg").textContent = "✕ Sign in for me needs a username, a password and the text shown when signed in."; return; }
        config.login = { mode: $("#lg-mode").value, url: lurl, username: $("#lg-user").value.trim(), password: pw, check_text: check,
          check_url: $("#lg-check-url").value.trim() || null, username_field: $("#lg-ufield").value.trim() || null,
          token_path: $("#lg-token").value.trim() || null };
      }
      const identities = readIdents();
      if (identities.length) config.identities = identities;
      const bad = [], rules = $("#c-rules").value.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
        const at = l.indexOf(" :") >= 0 ? l.indexOf(" :") + 1 : l.lastIndexOf(":");
        const r = { path: l.slice(0, at).trim(), roles: l.slice(at + 1).split(",").map((x) => x.trim()).filter(Boolean) };
        if (at < 1 || !r.path.startsWith("/") || !r.roles.length) bad.push(l);
        return r;
      });
      const why = bad.length ? `This access rule is not "path : roles": ${bad[0]}` : rules.length && !identities.length ? "Access rules need test identities to check them with." : "";
      if (why) { $("#vmsg").className = "validate-msg err"; $("#vmsg").textContent = "✕ " + why; return; }
      if (rules.length) config.role_rules = rules;
    }
    const half = (config.identities || config.api?.identities || []).find((i) => i.login && !(i.login.username && i.login.password && i.login.check_text));
    if (half) { $("#vmsg").className = "validate-msg err"; $("#vmsg").textContent = `✕ ${half.name}: Sign in for me needs a username, a password and the text shown when signed in.`; return; }
    const names = (config.identities || config.api?.identities || []).map((i) => i.name);
    if (new Set(names).size !== names.length) { $("#vmsg").className = "validate-msg err"; $("#vmsg").textContent = "✕ Each identity needs a different name."; return; }
    const body = { target: $("#target").value.trim(), authorized: true, config };
    const btn = $("#btn-start"); btn.disabled = true;
    try {
      const r = await api("/api/scans", { method: "POST", body: JSON.stringify(body) });
      state.tab = "overview";
      location.hash = `#/scan/${r.id}`;
      refreshSidebar();
    } catch (err) { $("#vmsg").className = "validate-msg err"; $("#vmsg").textContent = "✕ " + err.message; btn.disabled = false; }
  }

  // ---------------------------------------------------------------- Scans list
  async function viewScans() {
    crumbs("<b>Scans</b>");
    $("#top-actions").innerHTML = `<a class="btn primary" href="#/new">${I.play}New scan</a>`;
    await refreshSidebar();
    const list = state.scans;
    const tot = { critical: 0, high: 0, medium: 0, low: 0 };
    list.forEach((s) => SEVS.slice(0, 4).forEach((k) => (tot[k] += s.summary?.severity_counts?.[k] || 0)));
    $("#view").innerHTML = `
      <div class="row" style="margin-bottom:18px"><div class="grow"><h1 class="page">Security assessments</h1><div class="sub">${list.length} scan${list.length === 1 ? "" : "s"} · findings across all targets</div></div></div>
      <div class="kpis" style="grid-template-columns:repeat(5,1fr)">
        <div class="card kpi"><div class="l">Scans</div><div class="v">${list.length}</div></div>
        ${SEVS.slice(0, 4).map((k) => `<div class="card kpi"><span class="sn" title="CVSS v3.1 band">${CVSS_BAND[k]}</span><div class="l"><i class="sw" style="background:${SEV_VAR[k]}"></i>${k[0].toUpperCase() + k.slice(1)}</div><div class="v">${tot[k]}</div></div>`).join("")}
      </div>
      <div class="card">${list.length ? `<table class="tbl stub-rows"><thead><tr><th>Scan no.</th><th>Target</th><th>Status</th><th>Verification</th><th>Grade</th><th>Findings</th><th>Started</th><th></th></tr></thead><tbody>
        ${list.map((s) => {
          const c = s.summary?.severity_counts || {};
          const proven = s.summary?.status_counts?.confirmed || 0;
          return `<tr class="click" data-id="${esc(s.id)}"><td class="serial">${serial("S", s.id)}</td><td class="cell-main"><div class="ftitle">${esc(host(s.target))}</div><div class="furl ellipsis">${esc(s.target)}</div></td>
          <td>${pill(s.status)}${s.status === "running" && s.progress != null ? ` <span class="muted mono small">${Math.round(s.progress)}%</span>` : ""}</td>
          <td>${proven ? `<span class="proof" title="${proven} finding(s) verified automatically with evidence">${seal(false)}${proven} verified</span>` : '<span class="dim small">none verified</span>'}</td>
          <td><span class="grade sm ${esc(s.summary?.grade || "q")}">${esc(s.summary?.grade || "–")}</span></td>
          <td>${sevBar(c)}</td><td class="muted small">${ago(s.created)}</td>
          <td style="text-align:right"><button class="btn ghost" data-del="${esc(s.id)}" title="Delete">${I.trash}</button></td></tr>`;
        }).join("")}</tbody></table>` : `<div class="empty">${I.shield}<div>No scans yet</div><div style="margin-top:12px"><a class="btn accent" href="#/new">${I.play}Start your first scan</a></div></div>`}</div>`;
    $("#view").onclick = onListClick;
    if (list.some((s) => s.status === "running" || s.status === "queued")) state.poll = setTimeout(() => { if (location.hash.replace(/^#/, "") in { "": 1, "/": 1 }) viewScans(); }, 3000);
  }
  async function onListClick(e) {
    const del = e.target.closest("[data-del]");
    if (del) {
      e.stopPropagation();
      if (!confirm("Delete this scan and its results permanently?")) return;
      try { await api(`/api/scans/${del.dataset.del}`, { method: "DELETE" }); toast("Scan deleted"); viewScans(); } catch (err) { toast(err.message); }
      return;
    }
    const tr = e.target.closest("tr[data-id]");
    if (tr) location.hash = `#/scan/${tr.dataset.id}`;
  }
  function sevBar(c) {
    return `<div class="row" style="gap:6px">${SEVS.slice(0, 4).map((k) => c[k] ? `<span class="sev ${k}">${c[k]}</span>` : "").join("") || '<span class="dim small">none</span>'}</div>`;
  }

  // ---------------------------------------------------------------- Scan view
  async function viewScan(id) {
    let d;
    try { d = await api(`/api/scans/${id}`); } catch (e) {
      $("#view").innerHTML = `<div class="empty">Scan not found. <a href="#/">Back to scans</a></div>`; return;
    }
    state.scan = d;
    state.events = d.events || [];
    state.eventCount = d.event_count || state.events.length;
    renderScan();
    if (d.status === "running" || d.status === "queued") schedulePoll();
  }
  function schedulePoll() {
    stopPoll();
    state.poll = setTimeout(async () => {
      const s = state.scan;
      if (!s || !location.hash.includes(s.id)) return;
      try {
        const d = await api(`/api/scans/${s.id}?since=${state.eventCount}`);
        const newEvents = d.events || [];
        state.events = state.events.concat(newEvents).slice(-3000);
        state.eventCount = d.event_count;
        d.events = state.events;
        const wasRunning = s.status === "running" || s.status === "queued";
        state.scan = d;
        renderScan(true);
        if (d.status === "running" || d.status === "queued") schedulePoll();
        else if (wasRunning) { toast(`Scan ${d.status}`); refreshSidebar(); }
      } catch { schedulePoll(); }
    }, 1200);
  }

  function renderScan(update) {
    const d = state.scan;
    const running = d.status === "running" || d.status === "queued";
    crumbs(`<a href="#/">Scans</a> <span class="dim">/</span> <b>${esc(host(d.target))}</b>`);
    $("#top-actions").innerHTML = `
      ${running ? `<button class="btn danger" id="btn-cancel">${I.stop}Cancel scan</button>` : `<button class="btn" id="btn-rescan">${I.redo}Rescan</button>`}
      <div class="menu" id="rep-menu"><button class="btn primary" id="btn-rep">${I.down}Report</button>
        <div class="menu-pop">
          <a href="/api/scans/${esc(d.id)}/report.html" target="_blank" rel="noopener">View HTML report<span>.html</span></a>
          <a href="/api/scans/${esc(d.id)}/report.html?download=1">Download HTML<span>.html</span></a>
          <a href="/api/scans/${esc(d.id)}/report.html" target="_blank" rel="noopener" data-pdf>Print / save as PDF<span>.pdf</span></a>
          <a href="/api/scans/${esc(d.id)}/report.json">Download JSON<span>.json</span></a>
          <a href="/api/scans/${esc(d.id)}/report.csv">Download CSV<span>.csv</span></a>
        </div></div>`;
    $("#btn-cancel")?.addEventListener("click", async () => {
      try { await api(`/api/scans/${d.id}/cancel`, { method: "POST" }); toast("Cancelling…"); } catch (e) { toast(e.message); }
    });
    $("#btn-rescan")?.addEventListener("click", () => { location.hash = "#/new"; setTimeout(() => viewNew({ target: d.target, config: d.config }), 0); });
    $("#btn-rep").addEventListener("click", (e) => { e.stopPropagation(); $("#rep-menu").classList.toggle("open"); });

    const f = d.findings || [];
    const actionable = f.filter((x) => x.status === "confirmed" || x.status === "potential");
    const ti = d.target_info || {};
    const keepScroll = update ? $(".console")?.scrollTop : null;
    const consoleAtBottom = update ? (() => { const c = $(".console"); return !c || c.scrollTop + c.clientHeight >= c.scrollHeight - 30; })() : true;

    if (update && state.tab === "findings" && $("#ftable")) {
      // Only refresh progress & findings table to keep filter inputs focused
      $("#progress-slot").innerHTML = progressCard(d);
      $$(".tab .c").forEach((el) => { if (el.dataset.k === "findings") el.textContent = actionable.length; });
      renderFindingsTable();
      return;
    }
    $("#view").innerHTML = `
      <div class="scan-head"><div class="favicon">${esc((ti.host || host(d.target))[0]?.toUpperCase() || "?")}</div>
        <div class="grow"><div class="row"><h1 class="page ellipsis">${esc(ti.host || host(d.target))}</h1>${pill(d.status)}</div>
        <div class="sub mono ellipsis">${esc(d.target)} · ${esc((ti.ips || []).join(", "))} · started ${esc(fmtTime(d.started || d.created))} · ${dur(d.started, d.finished)}</div>
        ${d.error ? `<div class="small" style="color:var(--err);margin-top:6px">${esc(d.error)}</div>` : ""}</div></div>
      <div id="progress-slot">${progressCard(d)}</div>
      <div class="tabs">${[["overview", "Overview"], ["findings", "Findings", actionable.length],
        ...(d.status === "completed" && d.kind !== "api" && d.kind !== "llm" ? [["controls", "Controls", d.extra?.controls ? (d.extra.controls.counts?.bypassed || 0) : null]] : []),
        ...(d.status === "completed" ? [["chains", "Attack chains", d.extra?.chains ? d.extra.chains.length : null]] : []),
        ...(d.status === "completed" && d.kind !== "api" && d.kind !== "llm" && d.extra?.simulation ? [["simulation", "Attack simulation", d.extra.simulation.counts?.confirmed || null]] : []),
        ["coverage", "Coverage"], d.kind === "api" ? ["site", "API inventory", (d.site?.operations || []).length] : d.kind === "llm" ? ["site", "Probe transcript", (d.site?.transcript || []).length] : ["site", "Site map", (d.site?.pages || []).length], ...(d.kind !== "llm" && d.status === "completed" ? [["paths", "Attack paths"]] : []), ["activity", "Activity", state.eventCount]]
        .map(([k, l, c]) => `<div class="tab ${state.tab === k ? "active" : ""}" data-tab="${k}">${l}${c != null ? `<span class="c" data-k="${k}">${c}</span>` : ""}</div>`).join("")}</div>
      <div id="tab-body"></div>`;
    $(".tabs").addEventListener("click", (e) => {
      const t = e.target.closest(".tab");
      if (!t) return;
      state.tab = t.dataset.tab;
      history.replaceState(null, "", `#/scan/${d.id}/${state.tab}`);
      renderScan();
    });
    const body = $("#tab-body");
    if (state.tab === "overview") body.innerHTML = overview(d);
    else if (state.tab === "findings") renderFindings(body);
    else if (state.tab === "coverage") body.innerHTML = coverage(d);
    else if (state.tab === "controls") window.CataphractAssurance.renderControls(body, d);
    else if (state.tab === "chains") window.CataphractAssurance.renderChains(body, d);
    else if (state.tab === "simulation") window.CataphractAssurance.renderSimulation(body, d);
    else if (state.tab === "site") body.innerHTML = d.kind === "api" ? apiInventory(d) : d.kind === "llm" ? llmTranscript(d) : sitemap(d);
    else if (state.tab === "activity") body.innerHTML = activity();
    else if (state.tab === "paths") window.CataphractPentest.render(body, d);
    body.addEventListener("click", onBodyClick);
    const c = $(".console");
    if (c) c.scrollTop = consoleAtBottom ? c.scrollHeight : keepScroll;
  }

  function progressCard(d) {
    const running = d.status === "running" || d.status === "queued";
    if (!running && d.status === "completed") return "";
    const idx = PHASES.findIndex((p) => p[0] === d.phase);
    const runningMod = (d.modules || []).find((m) => m.status === "running");
    return `<div class="card progress-card">
      <div class="steps">${PHASES.map((p, i) => `<div class="step ${i < idx || d.status === "completed" ? "done" : i === idx ? "cur" : ""}"><span class="n">${i < idx ? "✓" : i + 1}</span>${p[1]}</div>`).join("")}</div>
      <div class="bar ${running && d.progress < 3 ? "indet" : ""}"><i style="width:${Math.max(2, d.progress)}%"></i></div>
      <div class="stats"><span>Progress <b>${Math.round(d.progress)}%</b></span><span>Phase <b>${esc(d.phase)}</b></span>
        ${runningMod ? `<span>Module <b>${esc(runningMod.id)} ${esc(runningMod.name)}</b></span>` : ""}
        <span>Requests <b>${d.requests}</b> / ${d.request_budget}</span><span>Elapsed <b>${dur(d.started, d.finished)}</b></span>
        <span>Findings <b>${(d.findings || []).length}</b></span></div></div>`;
  }

  function donut(counts) {
    const total = SEVS.reduce((n, k) => n + (counts[k] || 0), 0);
    const R = 52, C = 2 * Math.PI * R;
    let off = 0;
    const segs = total ? SEVS.filter((k) => counts[k]).map((k) => {
      const len = (counts[k] / total) * C;
      const s = `<circle r="${R}" cx="64" cy="64" fill="none" stroke="${SEV_VAR[k]}" stroke-width="14" stroke-dasharray="${Math.max(0, len - 2)} ${C}" stroke-dashoffset="${-off}" transform="rotate(-90 64 64)"/>`;
      off += len;
      return s;
    }).join("") : "";
    return `<svg width="128" height="128" viewBox="0 0 128 128"><circle r="${R}" cx="64" cy="64" fill="none" stroke="var(--panel-2)" stroke-width="14"/>${segs}
      <text x="64" y="62" text-anchor="middle" fill="var(--fg)" font-size="26" font-weight="650" font-family="Inter">${total}</text>
      <text x="64" y="80" text-anchor="middle" fill="var(--muted)" font-size="11" font-family="Inter">findings</text></svg>`;
  }

  function overview(d) {
    const s = d.summary || {};
    const c = s.severity_counts || {};
    const st = s.status_counts || {};
    const byOwasp = state.catView === "owasp";
    const byCat = byOwasp ? (s.by_category || {}) : (s.by_class || {});
    const cats = byOwasp ? catsFor(d) : (state.classes || []).filter((k) => byCat[k.id]);
    const maxCat = Math.max(1, ...cats.map((k) => SEVS.slice(0, 4).reduce((n, x) => n + ((byCat[k.id] || {})[x] || 0), 0)));
    const top = (d.findings || []).filter((x) => x.status === "confirmed" || x.status === "potential").slice(0, 8);
    const ti = d.target_info || {};
    const tls = d.extra?.tls || {};
    const libs = d.extra?.libraries || [];
    const grade = d.status === "completed" || d.status === "cancelled" ? s.grade : (s.total ? s.grade : "q");
    return `
      ${["queued", "running"].includes(d.status) ? "" : notCompleted(d.incomplete)}
      <div class="kpis">
        <div class="card kpi grade-kpi"><div class="grade ${esc(grade || "q")}">${grade === "q" ? "…" : esc(grade)}</div><div><div class="l">Risk score</div><div class="v">${s.risk_score ?? 0}<span class="muted" style="font-size:14px">/100</span></div></div></div>
        ${SEVS.map((k) => `<div class="card kpi"><div class="l"><i class="sw" style="background:${SEV_VAR[k]}"></i>${k === "info" ? "Info" : k[0].toUpperCase() + k.slice(1)}</div><div class="v">${c[k] || 0}</div></div>`).join("")}
      </div>
      <div class="grid g-main">
        <div class="grid">
          <div class="card"><div class="card-h"><h2>Findings by ${byOwasp ? "OWASP category" : "vulnerability class"}</h2><div class="grow"></div>
            <div class="segs" id="catview"><button data-cv="class" class="${byOwasp ? "" : "on"}">Class</button><button data-cv="owasp" class="${byOwasp ? "on" : ""}">OWASP</button></div></div>
            <div class="card-b catbars">${cats.length ? "" : '<div class="small dim">No confirmed or potential findings.</div>'}${cats.map((k) => {
              const b = byCat[k.id] || {};
              const n = SEVS.slice(0, 4).reduce((t, x) => t + (b[x] || 0), 0);
              return `<div class="catbar" data-cat="${byOwasp ? k.id : "class:" + k.id}"><div class="nm">${byOwasp ? `<b>${k.id}</b>` : ""}${esc(k.name)}</div>
                <div class="stack">${SEVS.slice(0, 4).map((x) => b[x] ? `<i style="width:${(b[x] / maxCat) * 100}%;background:${SEV_VAR[x]}"></i>` : "").join("")}</div><div class="n">${n}</div></div>`;
            }).join("")}</div></div>
          <div class="card"><div class="card-h"><h2>Top findings</h2><div class="grow"></div><a href="#" data-goto="findings" class="small">View all →</a></div>
            <div class="toplist">${top.length ? top.map((x) => `<div class="it" data-fid="${esc(x.id)}">${sev(x.severity)}<div class="grow ellipsis">${esc(x.title)}</div><span class="muted small ellipsis" style="max-width:150px">${esc(className(x.vuln_class))}</span>${tag(x.status)}</div>`).join("")
              : `<div class="empty">${d.status === "running" ? "Scanning… findings appear here in real time" : "No actionable findings"}</div>`}</div></div>
        </div>
        <div class="grid" style="align-content:start">
          <div class="card"><div class="card-h"><h2>Severity distribution</h2></div><div class="card-b donut-wrap">${donut(c)}
            <div class="legend">${SEVS.map((k) => `<div><i style="background:${SEV_VAR[k]}"></i>${k[0].toUpperCase() + k.slice(1)}<span>${c[k] || 0}</span></div>`).join("")}
              <div style="margin-top:6px;border-top:1px solid var(--line);padding-top:8px" class="small muted">${st.confirmed || 0} confirmed · ${st.potential || 0} to verify · ${st.not_assessable || 0} not assessable</div></div></div></div>
          ${window.CataphractAssurance.overviewCard(d)}
          <div class="card"><div class="card-h"><h2>Test modules</h2></div><div class="card-b modgrid">${(d.modules || []).map((m) => `
            <div class="mod ${esc(m.status)}" title="${esc(m.error || "")}"><div class="id">${esc(m.id)}<span class="muted">${m.findings || ""}</span></div><div class="nm">${esc(m.name)}</div>
            <div class="st">${m.status === "completed" ? "✓" : m.status === "failed" ? "✕" : m.status === "running" ? "●" : "○"} ${esc(m.status)}</div></div>`).join("")}</div></div>
          <div class="card"><div class="card-h"><h2>Target</h2></div><div class="card-b"><dl class="kv">
            <dt>Final URL</dt><dd>${esc(ti.final_url || d.target)}</dd>
            <dt>IP addresses</dt><dd>${esc((ti.ips || []).join(", ") || "—")}</dd>
            <dt>HTTP status</dt><dd>${esc(ti.status ?? "—")}</dd>
            <dt>Server</dt><dd>${esc(ti.server || "undisclosed")}${ti.powered_by ? " · " + esc(ti.powered_by) : ""}</dd>
            <dt>Title</dt><dd>${esc(ti.title || "—")}</dd>
            <dt>TLS</dt><dd>${tls.version ? esc(tls.version + " · " + (tls.cipher || "")) + (tls.expires_days != null ? ` · expires in ${tls.expires_days}d` : "") : "—"}</dd>
            <dt>Components</dt><dd>${libs.length ? libs.map((l) => esc(l.name + "@" + l.version)).join(", ") : "none fingerprinted"}</dd>
          </dl></div></div>
        </div>
      </div>
      ${(d.extra?.suspected || []).length ? `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Suspected exposures</h2><span class="tag">unverified</span>
        <div class="grow"></div><span class="small muted">from version banners via NVD · not findings, not scored</span></div><div class="card-b" style="display:grid;gap:10px">
        ${d.extra.suspected.map((x) => `<div class="small"><b>${esc(x.product)} ${esc(x.version)}</b> <span class="dim mono">${esc(x.banner)}</span>
          <div>${x.cves.slice(0, 8).map((c) => `<a class="mono" href="#/intel/cve/${esc(c.cve)}">${esc(c.cve)}</a>${c.cvss != null ? ` <span class="dim">${esc(c.cvss)}</span>` : ""}${c.kev ? ' <span class="tchip kev">KEV</span>' : ""}`).join(" · ")}${x.cves.length > 8 ? ` · +${x.cves.length - 8} more` : ""}</div>
          <div class="dim">${esc(x.note)}</div></div>`).join("")}</div></div>` : ""}`;
  }

  // findings
  function filteredFindings() {
    const { q, sev: sv, status, cat } = state.filters;
    const ql = q.toLowerCase();
    return (state.scan.findings || []).filter((f) =>
      (sv === "all" || f.severity === sv) &&
      (status === "all" || (status === "actionable" ? (f.status === "confirmed" || f.status === "potential") : f.status === status)) &&
      (cat === "all" || (cat.startsWith("class:") ? f.vuln_class === cat.slice(6) : f.owasp === cat)) &&
      (!ql || (f.title + " " + f.url + " " + f.parameter + " " + f.check_id + " " + f.cwe + " " + ((f.intel || {}).cves || []).join(" ")).toLowerCase().includes(ql)))
      .sort((a, b) => ((b.intel || {}).score || 0) - ((a.intel || {}).score || 0));
  }
  function renderFindings(body) {
    const fl = state.filters;
    const all = state.scan.findings || [];
    const cnt = (k) => all.filter((f) => f.severity === k && (fl.status === "all" || (fl.status === "actionable" ? ["confirmed", "potential"].includes(f.status) : f.status === fl.status))).length;
    body.innerHTML = `
      <div class="filters">
        <div class="search">${I.search}<input class="inp" id="fq" placeholder="Search title, URL, parameter, CWE…" value="${esc(fl.q)}"></div>
        <div class="segs" id="fsev"><button data-v="all" class="${fl.sev === "all" ? "on" : ""}">All</button>${SEVS.map((k) => `<button data-v="${k}" class="${fl.sev === k ? "on" : ""}"><i style="background:${SEV_VAR[k]}"></i>${cnt(k)}</button>`).join("")}</div>
        <select class="inp" id="fstatus">${[["actionable", "Actionable"], ["confirmed", "Confirmed"], ["potential", "Needs verification"], ["informational", "Informational"], ["not_assessable", "Not assessable"], ["all", "All statuses"]]
          .map(([v, l]) => `<option value="${v}" ${fl.status === v ? "selected" : ""}>${l}</option>`).join("")}</select>
        <select class="inp" id="fcat"><option value="all">All classes</option>
          <optgroup label="Vulnerability class">${(state.classes || []).filter((c) => all.some((f) => f.vuln_class === c.id)).map((c) => `<option value="class:${c.id}" ${fl.cat === "class:" + c.id ? "selected" : ""}>${esc(c.name)}</option>`).join("")}</optgroup>
          <optgroup label="OWASP mapping">${catsFor(state.scan).map((c) => `<option value="${c.id}" ${fl.cat === c.id ? "selected" : ""}>${c.id} ${esc(c.name)}</option>`).join("")}</optgroup></select>
      </div>
      <div class="card" id="ftable"></div>`;
    $("#fq").addEventListener("input", (e) => { fl.q = e.target.value; renderFindingsTable(); });
    $("#fsev").addEventListener("click", (e) => { const b = e.target.closest("button"); if (!b) return; fl.sev = b.dataset.v; $$("#fsev button").forEach((x) => x.classList.toggle("on", x === b)); renderFindingsTable(); });
    $("#fstatus").addEventListener("change", (e) => { fl.status = e.target.value; renderFindings(body); });
    $("#fcat").addEventListener("change", (e) => { fl.cat = e.target.value; renderFindingsTable(); });
    renderFindingsTable();
  }
  function renderFindingsTable() {
    const rows = filteredFindings();
    $("#ftable").innerHTML = rows.length ? `<table class="tbl"><thead><tr><th>Evidence no.</th><th>Priority</th><th>Severity</th><th>Finding</th><th>Class</th><th>CVSS</th><th>Verification</th><th title="0-100: how sure Cataphract is, separate from severity">Confidence</th></tr></thead><tbody>
      ${rows.map((f) => `<tr class="click" data-fid="${esc(f.id)}"><td class="serial">${serial("F", f.id)}</td><td>${window.CataphractIntel.tierBadge(f.intel)}${window.CataphractIntel.threatChips(f.intel)}</td><td>${sev(f.severity)}</td>
        <td><div class="ftitle">${esc(f.title)}</div><div class="furl ellipsis">${esc(f.url || "site-wide")}${f.parameter ? ` · <span style="color:var(--fg-2)">${esc(f.parameter)}</span>` : ""}${(f.affected || []).length > 1 ? ` · +${f.affected.length - 1} more` : ""}</div></td>
        <td class="small">${esc(className(f.vuln_class))}<div class="mono dim" style="font-size:11px">${esc(f.owasp)}${f.cwe ? " · " + esc(f.cwe) : ""}</div></td><td class="cvss">${f.cvss_score != null ? f.cvss_score.toFixed(1) : "—"}</td><td>${verified(f)}</td><td>${window.CataphractAssurance.tableBadges(f)}</td></tr>`).join("")}
      </tbody></table>` : `<div class="empty">No findings match the current filters</div>`;
  }

  function onBodyClick(e) {
    const fr = e.target.closest("[data-fid]");
    if (fr) { e.preventDefault(); return openFinding(fr.dataset.fid); }
    const g = e.target.closest("[data-goto]");
    if (g) { e.preventDefault(); state.tab = g.dataset.goto; history.replaceState(null, "", `#/scan/${state.scan.id}/${state.tab}`); renderScan(); return; }
    const cv = e.target.closest("[data-cv]");
    if (cv) { state.catView = cv.dataset.cv; renderScan(); return; }
    const cb = e.target.closest("[data-cat]");
    if (cb) { state.filters.cat = cb.dataset.cat; state.filters.status = "actionable"; state.tab = "findings"; history.replaceState(null, "", `#/scan/${state.scan.id}/findings`); renderScan(); }
  }

  function codeBlock(text, hl) {
    let h = esc(text);
    if (hl) { const eh = esc(hl); if (eh && h.includes(eh)) h = h.split(eh).join(`<mark>${eh}</mark>`); }
    return `<div class="code"><button class="btn ghost cp" data-copy>Copy</button><pre>${h}</pre></div>`;
  }
  function openFinding(id) {
    const f = (state.scan.findings || []).find((x) => x.id === id);
    if (!f) return;
    const ev = f.evidence || {};
    const hl = ev.payload && !String(ev.payload).startsWith("'") ? null : null;
    const marker = (ev.snippet || "").match(/<owz\w+>|owz[a-z]\w{4,}/)?.[0];
    $("#drawer-h").innerHTML = `<div class="row">${sev(f.severity)}${f.status === "confirmed" ? `<span class="proof" title="Verified automatically with evidence">${seal(true)}${proofMethod(f)}</span>` : tag(f.status)}<span class="mono muted small">${esc(f.owasp)} · ${esc(f.check_id)}</span><div class="grow"></div><button class="btn ghost" id="dclose">${I.x}</button></div><h2>${esc(f.title)}</h2>`;
    const sections = [];
    sections.push(`<div class="meta">
      <div><div class="l">CVSS 3.1</div><div class="v">${f.cvss_score != null ? f.cvss_score.toFixed(1) : "n/a"}</div></div>
      <div><div class="l">Confidence</div><div class="v">${esc(f.confidence)}</div></div>
      <div><div class="l">CWE</div><div class="v">${f.cwe ? `<a href="https://cwe.mitre.org/data/definitions/${esc(f.cwe.replace("CWE-", ""))}.html" target="_blank" rel="noopener noreferrer">${esc(f.cwe)}</a>` : "—"}</div></div>
      <div><div class="l">Class</div><div class="v">${esc(className(f.vuln_class))}<div class="mono dim" style="font-size:11px;font-weight:500">${esc(f.owasp)} mapping</div></div></div></div>`);
    if (f.parameter) sections.push(`<div class="small muted" style="margin:-8px 0 14px">Parameter <span class="mono" style="color:var(--fg)">${esc(f.parameter)}</span></div>`);
    if (f.cvss_vector) sections.push(`<div class="mono small muted" style="margin:-8px 0 14px">${esc(f.cvss_vector)}</div>`);
    if (f.url) sections.push(`<div class="sec"><h3>Location</h3><div class="mono" style="word-break:break-all">${esc(f.url)}</div></div>`);
    sections.push(`<div class="sec"><h3>Description</h3><p>${esc(f.description)}</p></div>`);
    if (f.impact) sections.push(`<div class="sec"><h3>Impact</h3><p>${esc(f.impact)}</p></div>`);
    if (f.remediation) sections.push(`<div class="sec"><h3>Remediation</h3><p>${esc(f.remediation)}</p></div>`);
    sections.push(...window.CataphractAssurance.drawerSections(f, state.scan));
    if ((f.affected || []).length > 1) sections.push(`<div class="sec"><h3>Affected locations (${f.affected.length})</h3>${codeBlock(f.affected.join("\n"))}</div>`);
    if (ev.payload || ev.true_payload) sections.push(`<div class="sec"><h3>Payload</h3>${codeBlock(ev.payload || `TRUE:  ${ev.true_payload}\nFALSE: ${ev.false_payload}\nsimilarity true=${ev.true_similarity} false=${ev.false_similarity}`)}</div>`);
    if (ev.original_url) sections.push(`<div class="sec"><h3>Original → modified request</h3>${codeBlock(ev.original_url + "\n" + ev.modified_url)}</div>`);
    if (ev.snippet) sections.push(`<div class="sec"><h3>Evidence</h3>${codeBlock(ev.snippet, marker)}</div>`);
    if (ev.advisories) sections.push(`<div class="sec"><h3>Advisories</h3>${codeBlock(ev.advisories.join("\n"))}</div>`);
    if (ev.request) sections.push(`<div class="sec"><h3>HTTP request</h3>${codeBlock(ev.request)}</div>`);
    if (ev.response) sections.push(`<div class="sec"><h3>HTTP response headers</h3>${codeBlock(ev.response)}</div>`);
    if ((f.references || []).length) sections.push(`<div class="sec reflist"><h3>References</h3>${f.references.map((r) => `<a href="${esc(r)}" target="_blank" rel="noopener noreferrer">${esc(r)}</a>`).join("")}</div>`);
    void hl;
    const pi = f.cvss_vector ? 2 : 1;  // after the metadata grid (and CVSS vector line)
    sections.splice(pi, 0, window.CataphractIntel.priorityBlock(f), `<div class="sec" id="remediate-slot"></div>`, `<div class="sec" id="verify-slot"></div>`, `<div class="sec" id="ticket-slot"></div>`);
    $("#drawer-b").innerHTML = sections.join("");
    window.CataphractViews.remediatePanel($("#remediate-slot"), state.scan, f);
    verifyPanel($("#verify-slot"), state.scan.id, state.scan.kind || "web", f);
    ticketPanel($("#ticket-slot"), state.scan.id, f);
    $("#drawer").classList.add("open");
    $("#scrim").classList.add("open");
    $("#dclose").addEventListener("click", closeDrawer);
    $("#drawer-b").scrollTop = 0;
  }
  /** Live fix verification: retest button + verification history for one finding. */
  async function verifyPanel(el, scanId, kind, f, jobId) {
    if (!el || !f || !f.fingerprint) return;
    const RES = { fixed: ["Fixed", "cls-ok"], still_reproducible: ["Still reproducible", ""], inconclusive: ["Inconclusive", ""] };
    const retestable = kind === "web" && /^A(0[1-9]|10)$/.test(f.owasp || "") && ["confirmed", "potential"].includes(f.status);
    let timer = null;
    const render = async () => {
      let hist = [];
      try { hist = await api(`/api/findings/${encodeURIComponent(f.fingerprint)}/verifications`); } catch (e) { /* not fatal */ }
      const running = hist.some((v) => v.status === "running");
      const role = window.CataphractViews.role?.() || "viewer";
      el.innerHTML = `<h3>Fix verification</h3>
        <p class="small muted" style="margin:0 0 8px">Re-runs the ${esc(f.owasp)} checks against the live target and records whether this issue is still reproducible. The original evidence is kept.</p>
        ${retestable && role !== "viewer" ? `<button class="btn" data-retest ${running ? "disabled" : ""}>${running ? "Retest running…" : "Retest on live target"}</button>` : ""}
        ${!retestable ? '<div class="small dim">API, AI and third-party findings are verified by re-running their assessment.</div>' : ""}
        ${hist.length ? `<table class="tbl" style="margin-top:10px"><tbody>${hist.map((v) => `<tr><td class="small">${esc(fmtTime(v.created))}</td>
          <td>${v.status === "running" ? '<span class="pill running"><span class="d"></span>running</span>'
            : `<span class="tag ${(RES[v.result] || ["", ""])[1]}">${esc((RES[v.result] || [v.result])[0])}</span>`}</td>
          <td class="small muted">${esc((v.detail || {}).detail || "")}${v.job_id ? " · after remediation job" : ""}</td>
          <td>${v.retest_scan_id ? `<a class="small" href="#/scan/${esc(v.retest_scan_id)}/findings">scan</a>` : ""}</td></tr>`).join("")}</tbody></table>` : ""}`;
      if (running) timer = setTimeout(() => { if (document.body.contains(el)) render(); }, 3000);
    };
    el.onclick = async (e) => {
      if (!e.target.closest("[data-retest]")) return;
      if (!confirm("Re-run this check against the live target now? It uses usage credits like a scan.")) return;
      try { await api(`/api/scans/${scanId}/findings/${f.id}/retest`, { method: "POST", body: JSON.stringify(jobId ? { job_id: jobId } : {}) }); toast("Retest started"); }
      catch (err) { toast(err.message); }
      clearTimeout(timer); render();
    };
    render();
  }
  /** Tickets for a finding: create in a connected tracker, show linked tickets with synced status. */
  async function ticketPanel(el, scanId, f) {
    if (!el || !f || !["confirmed", "potential"].includes(f.status)) return;
    let integ = [], tickets = [];
    try { [integ, tickets] = await Promise.all([api("/api/ticketing/integrations"), f.fingerprint ? api(`/api/findings/${encodeURIComponent(f.fingerprint)}/tickets`) : []]); }
    catch (e) { return; }
    const role = window.CataphractViews.role?.() || "viewer";
    const ST = { open: "open", in_progress: "in progress", done: "done" };
    el.innerHTML = `<h3>Tickets</h3>
      ${tickets.length ? tickets.map((t) => `<div class="row small" style="margin-bottom:6px"><span class="tag ${t.status === "done" ? "cls-ok" : ""}">${esc(ST[t.status] || t.status)}</span>
        <a href="${esc(t.url)}" target="_blank" rel="noopener noreferrer">${esc(t.provider)} ${esc(t.external_id.length > 12 ? "" : t.external_id)} ↗</a>
        ${t.status === "done" ? '<span class="dim">closed in the tracker; retest to verify the fix</span>' : ""}</div>`).join("") : ""}
      ${integ.length && role !== "viewer" ? `<div class="row" style="margin-top:6px"><select class="inp" id="tkt-int" style="max-width:240px">${integ.map((i) => `<option value="${esc(i.id)}">${esc(i.name)} (${esc(i.provider)})</option>`).join("")}</select>
        <button class="btn" id="tkt-create">Create ticket</button></div>` : !integ.length ? '<div class="small dim">Connect GitHub Issues, Jira or Linear in Settings to create tickets.</div>' : ""}`;
    const b = el.querySelector("#tkt-create");
    if (b) b.onclick = async () => {
      b.disabled = true;
      try { const t = await api("/api/tickets", { method: "POST", body: JSON.stringify({ integration_id: el.querySelector("#tkt-int").value, scan_id: scanId, finding_id: f.id }) });
        toast("Ticket created"); ticketPanel(el, scanId, f); window.open(t.url, "_blank", "noopener"); }
      catch (err) { toast(err.message); b.disabled = false; }
    };
  }
  function closeDrawer() { $("#drawer").classList.remove("open"); $("#scrim").classList.remove("open"); }

  function coverage(d) {
    const mods = Object.fromEntries((d.modules || []).map((m) => [m.id, m]));
    const byCat = d.summary?.by_category || {};
    return `<div class="covgrid">${catsFor(d).map((c) => {
      const m = mods[c.id] || {};
      const b = byCat[c.id] || {};
      const na = (d.findings || []).filter((f) => f.owasp === c.id && f.status === "not_assessable");
      return `<div class="card cov"><div class="card-h"><span class="mono" style="font-weight:600;color:var(--accent-2)">${c.id}</span><h2>${esc(c.name)}</h2><div class="grow"></div>${pill(m.status || "pending")}</div>
        <div class="card-b"><div class="small muted">${esc(c.description)}</div>
        <div class="row" style="margin-top:10px;gap:6px">${SEVS.slice(0, 4).map((k) => b[k] ? `<span class="sev ${k}">${b[k]} ${k}</span>` : "").join("") || '<span class="small dim">No actionable findings</span>'}</div>
        <ul>${c.tests.map((t) => `<li>${esc(t)}</li>`).join("")}${c.not_assessable.map((t) => `<li class="na">${esc(t)} — not externally assessable</li>`).join("")}</ul>
        ${m.error ? `<div class="small" style="color:var(--warn);margin-top:8px">${esc(m.error)}</div>` : ""}
        ${na.length ? `<div class="small dim" style="margin-top:8px">${na.length} control(s) flagged for manual review</div>` : ""}</div></div>`;
    }).join("")}</div>`;
  }

  const className = (id) => ((state.classes || []).find((c) => c.id === id) || {}).name || "Other";
  function catsFor(d) { return d && d.kind === "api" ? state.apiCatalog : d && d.kind === "llm" ? state.llmCatalog : state.catalog; }

  function llmTranscript(d) {
    const s = d.site || {};
    const l = s.llm || {};
    return `<div class="grid"><div class="card"><div class="card-h"><h2>Endpoint</h2></div><div class="card-b"><dl class="kv">
        <dt>Endpoint</dt><dd>${esc(l.method || "")} ${esc(l.endpoint || "")}</dd><dt>Reply field</dt><dd>${esc(l.response_path || "")}</dd>
        <dt>Probes sent</dt><dd>${l.probes_sent || 0}</dd><dt>Canary</dt><dd>${l.canary_configured ? "configured" : "not configured (leakage is heuristic)"}</dd>
        <dt>Render URL</dt><dd>${l.render_url ? "tested" : "not provided"}</dd></dl></div></div>
      <div class="card"><div class="card-h"><h2>Probe transcript</h2><span class="small muted">secrets in replies are masked before storage</span></div>
        <table class="tbl"><thead><tr><th>Probe</th><th>Prompt</th><th>Reply</th><th>Status</th><th>Latency</th></tr></thead><tbody>
        ${(s.transcript || []).map((t) => `<tr><td class="mono small">${esc(t.probe)}</td><td class="small" style="max-width:280px">${esc(t.prompt)}</td>
          <td class="small mono" style="max-width:420px;word-break:break-word">${esc(t.reply)}</td><td class="mono small">${esc(t.status)}</td><td class="small muted">${t.ms} ms</td></tr>`).join("")}</tbody></table></div></div>`;
  }

  function apiInventory(d) {
    const s = d.site || {};
    const a = s.api || {};
    const ops = s.operations || [];
    const st = (v) => v == null ? '<span class="dim">–</span>' : `<span class="mono small" style="color:${v < 300 ? "var(--err)" : "var(--ok)"}">${v}</span>`;
    return `<div class="grid">
      <div class="grid g-2">
        <div class="card"><div class="card-h"><h2>Specification</h2></div><div class="card-b"><dl class="kv">
          <dt>Title</dt><dd>${esc(a.title || "")} ${esc(a.version || "")}</dd><dt>Format</dt><dd>OpenAPI ${esc(a.spec_version || "")}</dd>
          <dt>Source</dt><dd>${esc(a.source || "")}</dd><dt>Operations</dt><dd>${a.operation_count || 0}</dd>
          <dt>Auth schemes</dt><dd>${esc(Object.entries(a.security_schemes || {}).map(([k, v]) => k + " (" + v + ")").join(", ") || "none declared")}</dd>
          <dt>Spec servers</dt><dd>${esc((a.servers || []).join(", ") || "—")}</dd></dl></div></div>
        <div class="card"><div class="card-h"><h2>Identities</h2><span class="small muted">${s.write_tests ? "write tests ON" : "read-only tests"}</span></div><div class="card-b">
          ${(s.identities || []).map((i) => `<div class="row small" style="padding:4px 0"><b>${esc(i.name)}</b><span class="tag">${esc(i.role)}</span><span class="dim">${esc(i.headers.join(", ") || "no credentials")}</span><span class="grow"></span><span>${i.owned_ids} owned IDs learned</span></div>`).join("") || '<div class="dim small">No identities: only unauthenticated tests ran.</div>'}
        </div></div></div>
      <div class="card"><div class="card-h"><h2>Operations</h2><span class="small muted">status codes: red = data returned where it should not be</span></div>
        ${ops.length ? `<table class="tbl"><thead><tr><th>Method</th><th>Path</th><th>Auth</th><th>No credentials</th><th>Cross-identity</th></tr></thead><tbody>
        ${ops.map((o) => `<tr><td class="mono small">${esc(o.method)}</td><td class="mono small">${esc(o.path)}${o.deprecated ? ' <span class="tag">deprecated</span>' : ""}<div class="dim small">${esc(o.summary || "")}</div></td>
          <td>${o.auth ? '<span class="tag">required</span>' : '<span class="dim small">public</span>'}</td>
          <td>${o.auth ? st(o.results?.unauthenticated) : '<span class="dim">n/a</span>'}</td>
          <td class="small">${Object.entries(o.results?.authz || {}).map(([k, v]) => `<div>${esc(k)}: ${st(v)}</div>`).join("") || '<span class="dim">–</span>'}</td></tr>`).join("")}</tbody></table>` : '<div class="empty">No operations</div>'}</div>
    </div>`;
  }

  function sitemap(d) {
    const s = d.site || {};
    const pages = s.pages || [], forms = s.forms || [], scripts = s.scripts || [], eps = s.endpoints || [];
    const tbl = (head, rows) => rows.length ? `<table class="tbl"><thead><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table>` : `<div class="empty">None discovered</div>`;
    return `<div class="grid">
      <div class="card"><div class="card-h"><h2>Pages</h2><span class="muted small">${pages.length}</span></div><div style="max-height:420px;overflow:auto">${tbl(["Status", "URL", "Title", "Depth", "Type"], pages.map((p) =>
        `<tr><td class="mono small">${esc(p.status)}</td><td class="mono small" style="word-break:break-all">${esc(p.url)}</td><td class="small">${esc(p.title)}</td><td class="mono small muted">${esc(p.depth)}</td><td class="small muted">${esc(p.content_type)}</td></tr>`))}</div></div>
      <div class="grid g-2">
        <div class="card"><div class="card-h"><h2>Forms</h2><span class="muted small">${forms.length}</span></div><div style="max-height:380px;overflow:auto">${tbl(["Method", "Action", "Inputs"], forms.map((f) =>
          `<tr><td class="mono small">${esc(f.method)}${f.has_password ? ' <span class="tag">auth</span>' : ""}</td><td class="mono small" style="word-break:break-all">${esc(f.action)}</td><td class="small muted">${esc(f.inputs.map((i) => i.name + ":" + i.type).join(", "))}</td></tr>`))}</div></div>
        <div class="card"><div class="card-h"><h2>Endpoints & parameters</h2><span class="muted small">${eps.length}</span></div><div style="max-height:380px;overflow:auto">${tbl(["Endpoint", "Parameters"], eps.map((e) =>
          `<tr><td class="mono small" style="word-break:break-all">${esc(e.url)}</td><td class="mono small muted">${esc(e.params.join(", ") || "—")}</td></tr>`).concat((s.js_endpoints || []).map((u) => `<tr><td class="mono small" style="word-break:break-all">${esc(u)}</td><td class="small muted">from JavaScript</td></tr>`)))}</div></div>
      </div>
      <div class="card"><div class="card-h"><h2>Scripts & stylesheets</h2><span class="muted small">${scripts.length} external · ${s.inline_scripts || 0} inline</span></div><div style="max-height:380px;overflow:auto">${tbl(["Type", "Source", "SRI", "Page"], scripts.map((x) =>
        `<tr><td class="small">${esc(x.kind)}</td><td class="mono small" style="word-break:break-all">${esc(x.src)}</td><td>${x.integrity ? '<span class="tag informational">yes</span>' : '<span class="tag">no</span>'}</td><td class="mono small muted" style="word-break:break-all">${esc(x.page)}</td></tr>`))}</div></div>
      ${(s.robots_disallow || []).length ? `<div class="card"><div class="card-h"><h2>robots.txt disallowed paths</h2></div><div class="card-b mono small">${(s.robots_disallow || []).map(esc).join("<br>")}</div></div>` : ""}
    </div>`;
  }

  function activity() {
    const ev = state.events || [];
    return `<div class="console">${ev.map((e) => `<div class="ln ${esc(e.level)}"><span class="t">${new Date(e.t * 1000).toLocaleTimeString()}</span><span class="m">${esc(e.module || "core")}</span><span class="x">${esc(e.msg)}</span></div>`).join("") || '<div class="empty">No events yet</div>'}</div>`;
  }

  // ---------------------------------------------------------------- Coverage (global)
  function viewCoverage() {
    crumbs("<b>Coverage</b>");
    const total = [state.catalog, state.apiCatalog, state.llmCatalog].reduce((n, l) => n + (l || []).reduce((m, c) => m + (c.tests || []).length, 0), 0);
    const classes = state.classes || [];
    $("#view").innerHTML = `<div style="margin-bottom:18px"><h1 class="page">What Cataphract tests</h1><div class="sub">${total} automated web, API and AI tests, plus cloud and attack-surface checks, organized into ${classes.length} vulnerability classes by CWE. The OWASP Top 10 lists are one mapping of these results, alongside the compliance frameworks; they don't limit what is tested. Dashed items can't be assessed from outside and are reported as "Not assessable".</div></div>
      <div class="card" style="margin-bottom:16px"><div class="card-h"><h2>Vulnerability classes</h2><div class="grow"></div><span class="small muted">${classes.length}</span></div>
        <div class="card-b grid g-3">${classes.map((c) => `<div><b>${esc(c.name)}</b><div class="small muted" style="margin-top:4px">${esc(c.desc)}</div>${c.cwes.length ? `<div class="mono dim cwe-list" style="font-size:11px;margin-top:6px">${c.cwes.length} CWE${c.cwes.length > 1 ? "s" : ""}: ${c.cwes.slice(0, 6).map((x) => `<span>${esc(x)}</span>`).join(" ")}${c.cwes.length > 6 ? " …" : ""}</div>` : ""}</div>`).join("")}</div></div>
      <div class="card" style="margin-bottom:16px"><div class="card-b grid g-3 small">
        <div>${tag("confirmed")}<div class="muted" style="margin-top:6px">Verified automatically with reproducible evidence (e.g. reflected marker, DB error, exposed file signature).</div></div>
        <div>${tag("potential")}<div class="muted" style="margin-top:6px">Indicator observed; requires manual verification before treating as a vulnerability.</div></div>
        <div>${tag("not_assessable")}<div class="muted" style="margin-top:6px">Security control that cannot be evaluated externally; listed so coverage gaps are explicit.</div></div>
      </div></div>
      <h2 style="margin:22px 0 4px;font-size:16px">Web test modules</h2><div class="sub" style="margin:0 0 12px">How the web engine is organized; each module is also the finding's OWASP Top 10:2025 mapping.</div>
      ${coverage({ modules: state.catalog.map((c) => ({ id: c.id, status: "available" })), findings: [], summary: {} })}`;
  }

  // ---------------------------------------------------------------- Global events
  document.addEventListener("click", (e) => {
    if (!e.target.closest("#rep-menu")) $("#rep-menu")?.classList.remove("open");
    const cp = e.target.closest("[data-copy]");
    if (cp) { navigator.clipboard?.writeText(cp.nextElementSibling.textContent).then(() => toast("Copied")); }
    const dg = e.target.closest("#drawer [data-goto]");
    if (dg && state.scan) { e.preventDefault(); closeDrawer(); state.tab = dg.dataset.goto; history.replaceState(null, "", `#/scan/${state.scan.id}/${state.tab}`); renderScan(); }
    const pdf = e.target.closest("[data-pdf]");
    if (pdf) {
      e.preventDefault();
      const w = window.open(pdf.getAttribute("href"), "_blank", "noopener=no");
      if (w) w.addEventListener("load", () => setTimeout(() => w.print(), 300));
    }
  });
  $("#scrim").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
  window.addEventListener("hashchange", route);

  // What a run did not get to check: an empty result from a check that did not finish is not a clean result.
  function notCompleted(items) {
    if (!(items || []).length) return "";
    return `<div class="card" role="note" style="margin-bottom:16px"><div class="card-h"><h2>Not completed</h2><span class="tag cls-warn">${items.length}</span></div>
      <div class="card-b small"><div class="muted" style="margin-bottom:6px">These checks failed or stopped early. Finding nothing there does not mean nothing is wrong.</div>
      ${items.map((i) => `<div><b>${esc(i.part)}</b>: ${esc(i.reason)}</div>`).join("")}</div></div>`;
  }

  window.Cataphract = { notCompleted, api, esc, $, $$, toast, pill, sev, tag, fmtTime, ago, dur, host, crumbs, nav, state, closeDrawer, route, I, SEVS, SEV_VAR , serial, seal, verified, proofMethod, verifyPanel };
  (async function init() {
    const ok = await window.CataphractViews.boot();
    if (!ok) return;
    try { const c = await api("/api/checks"); state.catalog = c.categories; state.apiCatalog = c.api_categories || []; state.llmCatalog = c.llm_categories || []; state.classes = c.classes || []; } catch { state.catalog = []; }
    await refreshSidebar();
    window.CataphractAdmin?.addNav();
    window.CataphractAgency?.addNav();
    if (!location.hash) location.hash = state.scans.length ? "#/" : "#/new";
    else route();
  })();
})();
