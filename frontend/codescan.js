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
      ${f.finding_id ? `<div class="sec" data-assess="${esc(f.finding_id)}"><div class="small dim">Loading the assessment…</div></div>` : ""}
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
      ${rows.length ? `<table class="tbl"><thead><tr><th>Severity</th><th>Finding</th><th>Priority</th><th>Where</th><th>Engine</th></tr></thead><tbody>
        ${rows.slice(0, st.limit).map((f) => `<tr class="click" data-cf="${esc(f.fingerprint)}" tabindex="0"><td>${sev(f.severity)}</td>
          <td><b>${esc(f.title)}</b>${f.baseline === "new" && d.baseline ? ' <span class="tag">new</span>' : ""}${f.test_code ? ' <span class="tchip dim">test code</span>' : ""}</td>
          <td class="small">${f.tier ? `<b>${esc(f.tier)}</b>` : ""}${f.exploitability ? ` <span class="tchip">${esc(f.exploitability)}</span>` : ""}</td>
          <td class="mono small">${esc(f.file)}:${esc(f.line)}</td><td class="small">${(f.engines || [f.engine]).map((e) => esc(ENGINE[e] || e)).join(" + ")}</td></tr>
          ${st.open === f.fingerprint ? `<tr><td colspan="5" style="padding:0">${detail(f)}</td></tr>` : ""}`).join("")}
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
    el.querySelectorAll("[data-assess]").forEach((box) => assessment(box, box.dataset.assess));
    el.querySelectorAll("[data-cf]").forEach((tr) => {
      const toggle = () => { st.open = st.open === tr.dataset.cf ? null : tr.dataset.cf; rerender(); };
      tr.addEventListener("click", toggle);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") toggle(); });
    });
  }

  /* Security intelligence for one finding (SI-S3..S7): the deterministic assessment, then opt-in AI reasoning, which
     never changes a verdict. Both endpoints answer 402 when the plan lacks them; the panel then says so briefly. */
  const VERDICT = { proven: "Proven", likely: "Likely exploitable", possible: "Possibly exploitable", theoretical: "Theoretical", unknown: "Unknown" };
  const REACH = { reachable_public: "reachable without login", reachable_authenticated: "reachable after login", reachable_internal: "reachable internally",
    test_only: "test code only", unreachable: "unreachable", unknown: "reachability unknown" };

  function cites(c) {
    const { esc } = S();
    return (c || []).length ? ` <span class="small dim mono">[${c.map((x) => esc(String(x).slice(0, 14))).join(", ")}]</span>` : "";
  }

  function reasoningHtml(r) {
    const { esc } = S();
    const run = (r.runs || [])[0];
    const budget = r.budget ? `<span class="small dim">${(r.budget.used_this_month || 0).toLocaleString()} of ${(r.budget.limit || 0).toLocaleString()} tokens used this month</span>` : "";
    if (!run) return `<div class="row" style="gap:10px;flex-wrap:wrap"><button class="btn ghost" data-ai="ask">Ask AI to explain</button>${budget}</div>`;
    if (run.status === "queued" || run.status === "running") return `<div class="small dim">AI reasoning is ${esc(run.status)}… <button class="btn ghost" data-ai="refresh">Refresh</button></div>`;
    if (run.status === "skipped") return `<div class="small">${esc(run.error || "The last AI run was skipped.")} <button class="btn ghost" data-ai="ask">Try again</button> ${budget}</div>`;
    if (run.status !== "completed") return `<div class="small">The last AI run ${esc(run.status)}${run.error ? `: ${esc(run.error)}` : ""}. <button class="btn ghost" data-ai="ask">Try again</button> ${budget}</div>`;
    return `<div class="small">
      ${(run.explanation || []).map((s) => `<p style="margin:4px 0">${esc(s.text)}${cites(s.cites)}</p>`).join("") || '<p class="dim">No cited explanation survived the citation check.</p>'}
      ${run.dropped_sentences ? `<p class="dim" style="margin:4px 0">${run.dropped_sentences} uncited sentence${run.dropped_sentences === 1 ? " was" : "s were"} dropped.</p>` : ""}
      ${(run.adjudications || []).length ? `<div style="margin-top:6px"><b>Proposed sanitizer judgements</b> <span class="dim">(proposals only; they change nothing)</span>${run.adjudications.map((a) =>
        `<div><span class="mono">${esc(a.function)}</span> ${a.sanitizes ? "sanitizes" : "does not sanitize"} ${esc(a.class || "")}: ${esc(a.reason)}${cites(a.cites)}
          ${a.sanitizes ? ` <button class="btn ghost" data-accept="${esc(a.function)}" data-run="${esc(run.id)}" title="Admins: treat it as a sanitizer from the next analysis on">Accept as sanitizer</button>` : ""}</div>`).join("")}</div>` : ""}
      ${(run.questions || []).length ? `<div style="margin-top:6px"><b>Questions that would settle it</b><ul style="margin:2px 0 0 18px">${run.questions.map((q) => `<li>${esc(q)}</li>`).join("")}</ul></div>` : ""}
      ${(run.hypotheses || []).length ? `<div style="margin-top:6px"><b>Attack-path hypotheses</b> <span class="dim">(inferred, never proven)</span>${run.hypotheses.map((h) =>
        `<div><span class="mono">${esc(h.from)} → ${esc(h.to)}</span>: ${esc(h.reason)}</div>`).join("")}</div>` : ""}
      <div class="row" style="gap:10px;margin-top:6px"><button class="btn ghost" data-ai="ask">Ask again</button>${budget}</div></div>`;
  }

  async function reasoning(box, id) {
    const { api, esc } = S();
    const slot = box.querySelector("[data-ai-slot]");
    if (!slot) return;
    let r;
    try { r = await api(`/api/v1/findings/${encodeURIComponent(id)}/reasoning`); }
    catch (e) { slot.innerHTML = /plan/i.test(e.message) ? '<div class="small muted">AI reasoning is part of Professional.</div>' : `<div class="small" style="color:var(--err)">${esc(e.message)}</div>`; return; }
    slot.innerHTML = reasoningHtml(r);
    slot.querySelector('[data-ai="refresh"]')?.addEventListener("click", () => reasoning(box, id));
    slot.querySelectorAll("[data-accept]").forEach((b) => b.addEventListener("click", async () => {
      if (!confirm(`Treat ${b.dataset.accept}() as a sanitizer for this class in every analysis from now on? Flows through it will no longer be reported. You can revoke it later.`)) return;
      b.disabled = true;
      try { const r = await api(`/api/v1/findings/${encodeURIComponent(id)}/reasoning/${encodeURIComponent(b.dataset.run)}/accept`, { method: "POST", body: JSON.stringify({ function: b.dataset.accept }) });
        S().toast(r.existing ? "Already accepted" : "Accepted. It takes effect at the next analysis."); b.textContent = "Accepted"; }
      catch (err) { S().toast(err.message); b.disabled = false; }
    }));
    slot.querySelector('[data-ai="ask"]')?.addEventListener("click", async (e) => {
      e.target.disabled = true;
      try { await api(`/api/v1/findings/${encodeURIComponent(id)}/reasoning`, { method: "POST", body: JSON.stringify({ tasks: ["explain", "adjudicate", "missing", "hypotheses"] }) }); }
      catch (err) { S().toast(err.message); }
      reasoning(box, id);
    });
  }

  async function assessment(box, id) {
    const { api, esc } = S();
    let a;
    try { a = await api(`/api/v1/findings/${encodeURIComponent(id)}/assessment`); }
    catch (e) {
      box.innerHTML = /plan/i.test(e.message) ? '<div class="small muted">Exploitability assessments are part of Essential and up.</div>'
        : /not been assessed/i.test(e.message) ? '<div class="small dim">Not assessed yet: run “Analyze codebase” again.</div>'
        : `<div class="small" style="color:var(--err)">${esc(e.message)}</div>`;
      return;
    }
    const ex = a.exploitability || {}, re = a.reachability || {}, c = a.confidence || {}, pr = a.priority || {}, xp = a.explanation || {};
    const pct = (v) => (typeof v === "number" ? `${Math.round(v)} %` : "–");
    const guards = (re.guards || []).map((g) => esc(typeof g === "string" ? g : g.kind || "")).filter(Boolean).join(", ");
    box.innerHTML = `<h3>Assessment</h3>
      <div class="small"><b>${esc(VERDICT[ex.verdict] || ex.verdict || "")}</b>${ex.rule ? ` <span class="dim mono">${esc(ex.rule)}</span>` : ""}
        · ${esc(REACH[re.verdict] || re.verdict || "")}${guards ? ` (guards: ${guards})` : ""}
        · detection confidence ${pct(c.detection)} · assessment confidence ${pct(c.assessment)}${pr.tier ? ` · <b>${esc(pr.tier)}</b> ${pr.score != null ? esc(Math.round(pr.score)) : ""}` : ""}</div>
      ${ex.why ? `<p class="small" style="margin:6px 0 0">${esc(ex.why)}</p>` : ""}
      ${xp.text ? `<p class="small" style="margin:6px 0 0">${esc(xp.text)}</p>` : ""}
      ${(a.missing || []).length ? `<div class="small" style="margin-top:6px"><b>Would settle it:</b><ul style="margin:2px 0 0 18px">${a.missing.map((m) => `<li>${esc(m.what || "")}${m.how_to_provide ? ` <span class="dim">${esc(m.how_to_provide)}</span>` : ""}</li>`).join("")}</ul></div>` : ""}
      <h3 style="margin-top:10px">AI reasoning</h3>
      <div class="small dim" style="margin:-2px 0 6px">Optional. It cites only verified evidence and never changes the assessment.</div>
      <div data-ai-slot><div class="small dim">Loading…</div></div>`;
    reasoning(box, id);
  }

  async function card(el, repoId) {
    if (!el) return;
    el.innerHTML = `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Code security</h2></div><div class="card-b small dim">Loading…</div></div>`;
    try { render(el, repoId, await S().api(`/api/repos/${encodeURIComponent(repoId)}/code-findings`)); }
    catch (e) { el.innerHTML = `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Code security</h2></div><div class="card-b small" style="color:var(--err)">${S().esc(e.message)}</div></div>`; }
  }

  window.CataphractCode = { card };
})();
