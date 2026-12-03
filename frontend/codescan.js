/* Cataphract: repository code security scan (SAST, taint, secrets) card. Escapes every server string. */
(() => {
  "use strict";
  const S = () => window.Cataphract;
  const ENGINE = { rules: "Rules", taint: "Taint trace", semgrep: "Semgrep", secrets: "Secrets" };
  const st = { sev: "all", engine: "all", q: "", hideTests: true, onlyNew: false, limit: 50, open: null };

  function filtered(fs) {
    const ql = st.q.toLowerCase();
    return fs.filter((f) => f.engine !== "iac"
      && (st.sev === "all" || f.severity === st.sev)
      && (st.engine === "all" || (f.engines || [f.engine]).includes(st.engine))
      && (!st.hideTests || !f.test_code)
      && (!st.onlyNew || f.baseline === "new")
      && (!ql || `${f.title} ${f.file} ${f.cwe} ${f.rule} ${f.code}`.toLowerCase().includes(ql)));
  }

  function detail(f) {
    const { esc } = S();
    const trace = (f.trace || []).length ? `<div class="sec"><h3>Source → sink trace</h3><ol class="small repro">${f.trace.map((s) =>
      `<li><span class="mono">${esc(s.file)}:${esc(s.line)}</span> ${esc(s.note || "")}<div class="mono dim">${esc(s.code || "")}</div></li>`).join("")}</ol></div>`
      : f.trace_steps ? `<div class="small muted">A ${f.trace_steps}-step trace from the request to this line is available on Professional (deep code analysis).</div>` : "";
    return `<div class="card-b code-detail">
      <p style="margin:0 0 8px">${esc(f.description)}</p>
      <div class="code"><pre>${esc(f.file)}:${esc(f.line)}\n${esc(f.code)}</pre></div>
      ${f.remediation ? `<p class="small" style="margin:8px 0 0"><b>Fix:</b> ${esc(f.remediation)}</p>` : ""}
      ${f.secure_example ? `<div class="small" style="margin-top:6px"><b>Secure example</b></div><div class="code"><pre>${esc(f.secure_example)}</pre></div>` : ""}
      ${f.secret ? `<p class="small" style="margin:8px 0 0">Value <span class="mono">${esc(f.secret.masked)}</span> · ${esc(f.secret.source)}${f.secret.commit ? ` · commit <span class="mono">${esc(f.secret.commit.slice(0, 10))}</span>` : ""}. Revoke it first; deleting the file does not remove it from history.</p>` : ""}
      ${trace}
      <p class="small dim" style="margin:8px 0 0">${esc(f.cwe || "")} · ${esc(f.owasp || "")} · engines: ${(f.engines || [f.engine]).map((e) => esc(ENGINE[e] || e)).join(", ")} · static finding, unverified until a runtime test or review confirms it${f.ai_pattern ? " · a mistake common in generated security code" : ""}</p>
    </div>`;
  }

  function render(el, repoId, cf) {
    const { esc, sev } = S();
    const all = (cf.findings || []).filter((f) => f.engine !== "iac");
    if (cf.not_in_plan) { el.innerHTML = `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Code security</h2></div><div class="card-b small">Your plan does not include the code security scan.</div></div>`; return; }
    if (!cf.analyzed) { el.innerHTML = `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Code security</h2></div><div class="card-b small dim">Run “Analyze codebase” to scan this branch for insecure code, request-to-sink flows and committed secrets.</div></div>`; return; }
    const rows = filtered(all);
    const s = cf.summary || {};
    const d = cf.diff || {};
    const c = {};
    all.forEach((f) => { c[f.severity] = (c[f.severity] || 0) + 1; });
    el.innerHTML = `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Code security</h2>
        <span class="small muted">${all.length} finding${all.length === 1 ? "" : "s"} · ${s.secrets || 0} secret${s.secrets === 1 ? "" : "s"} · ${s.ai_patterns || 0} control-misuse pattern${s.ai_patterns === 1 ? "" : "s"}
        ${d.baseline ? ` · vs previous analysis: <b>${(d.new || []).length}</b> new, <b>${(d.fixed || []).length}</b> fixed` : " · first analysis (baseline)"}</span>
        <div class="grow"></div><a class="btn ghost" href="/api/repos/${esc(repoId)}/code-findings.sarif">SARIF</a></div>
      <div class="filters" style="padding:10px 16px 0">
        <div class="search"><input class="inp" id="cs-q" placeholder="Search file, rule, CWE…" value="${esc(st.q)}" aria-label="Search code findings"></div>
        <div class="segs" id="cs-sev"><button data-v="all" class="${st.sev === "all" ? "on" : ""}">All</button>${["critical", "high", "medium", "low"].map((k) => `<button data-v="${k}" class="${st.sev === k ? "on" : ""}" title="${k}"><i style="background:var(--${k})"></i>${c[k] || 0}</button>`).join("")}</div>
        <select class="inp" id="cs-eng" aria-label="Engine"><option value="all">All engines</option>${Object.entries(ENGINE).map(([k, l]) => `<option value="${k}" ${st.engine === k ? "selected" : ""}>${l}</option>`).join("")}</select>
        <label class="small row" style="gap:6px"><input type="checkbox" id="cs-tests" ${st.hideTests ? "checked" : ""}>Hide test code</label>
        ${d.baseline ? `<label class="small row" style="gap:6px"><input type="checkbox" id="cs-new" ${st.onlyNew ? "checked" : ""}>New only</label>` : ""}
      </div>
      ${rows.length ? `<table class="tbl"><thead><tr><th>Severity</th><th>Finding</th><th>Where</th><th>Engine</th></tr></thead><tbody>
        ${rows.slice(0, st.limit).map((f) => `<tr class="click" data-cf="${esc(f.fingerprint)}" tabindex="0"><td>${sev(f.severity)}</td>
          <td><b>${esc(f.title)}</b>${f.baseline === "new" && d.baseline ? ' <span class="tag">new</span>' : ""}${f.test_code ? ' <span class="tchip dim">test code</span>' : ""}</td>
          <td class="mono small">${esc(f.file)}:${esc(f.line)}</td><td class="small">${(f.engines || [f.engine]).map((e) => esc(ENGINE[e] || e)).join(" + ")}</td></tr>
          ${st.open === f.fingerprint ? `<tr><td colspan="4" style="padding:0">${detail(f)}</td></tr>` : ""}`).join("")}
      </tbody></table>${rows.length > st.limit ? `<div class="card-b"><button class="btn ghost" id="cs-more">Show ${Math.min(50, rows.length - st.limit)} more of ${rows.length - st.limit}</button></div>` : ""}`
        : `<div class="empty">${all.length ? "No code findings match these filters" : "No insecure code patterns, request-to-sink flows or secrets found in this branch."}</div>`}
      ${(d.fixed || []).length ? `<details class="card-b small"><summary>${d.fixed.length} fixed since the previous analysis</summary>${d.fixed.slice(0, 30).map((x) => `<div>${esc(x.title)} <span class="mono dim">${esc(x.file)}:${esc(x.line)}</span></div>`).join("")}</details>` : ""}
      ${cf.deep_not_in_plan ? '<div class="card-b small muted">Professional adds step-by-step taint traces, secrets that survive in git history, and your own custom rules.</div>' : ""}</div>`;
    const rerender = () => render(el, repoId, cf);
    el.querySelector("#cs-q")?.addEventListener("input", (e) => { st.q = e.target.value; st.limit = 50; rerender(); el.querySelector("#cs-q")?.focus(); });
    el.querySelector("#cs-sev")?.addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) { st.sev = b.dataset.v; rerender(); } });
    el.querySelector("#cs-eng")?.addEventListener("change", (e) => { st.engine = e.target.value; rerender(); });
    el.querySelector("#cs-tests")?.addEventListener("change", (e) => { st.hideTests = e.target.checked; rerender(); });
    el.querySelector("#cs-new")?.addEventListener("change", (e) => { st.onlyNew = e.target.checked; rerender(); });
    el.querySelector("#cs-more")?.addEventListener("click", () => { st.limit += 50; rerender(); });
    el.querySelectorAll("[data-cf]").forEach((tr) => {
      const toggle = () => { st.open = st.open === tr.dataset.cf ? null : tr.dataset.cf; rerender(); };
      tr.addEventListener("click", toggle);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") toggle(); });
    });
  }

  async function card(el, repoId) {
    if (!el) return;
    el.innerHTML = `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Code security</h2></div><div class="card-b small dim">Loading…</div></div>`;
    try { render(el, repoId, await S().api(`/api/repos/${encodeURIComponent(repoId)}/code-findings`)); }
    catch (e) { el.innerHTML = `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Code security</h2></div><div class="card-b small" style="color:var(--err)">${S().esc(e.message)}</div></div>`; }
  }

  window.CataphractCode = { card };
})();
