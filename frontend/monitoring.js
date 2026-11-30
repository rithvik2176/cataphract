/* Cataphract continuous monitoring views. All server-derived strings are escaped. */
(() => {
  "use strict";
  const S = () => window.Cataphract;
  const SEV = ["critical", "high", "medium", "low"];
  const INTERVALS = [[15, "Every 15 minutes"], [60, "Hourly"], [360, "Every 6 hours"], [720, "Every 12 hours"], [1440, "Daily"], [10080, "Weekly"]];
  let poll = null;
  const stop = () => { if (poll) { clearTimeout(poll); poll = null; } };
  const role = () => window.CataphractViews.role?.() || "viewer";
  const can = (r) => ["viewer", "member", "admin", "owner"].indexOf(role()) >= ["viewer", "member", "admin", "owner"].indexOf(r);
  const ivl = (m) => (INTERVALS.find((i) => i[0] === m) || [m, `every ${m} min`])[1];
  const human = (s) => {
    if (s == null) return "—";
    if (s < 3600) return `${Math.round(s / 60)}m`;
    if (s < 86400) return `${(s / 3600).toFixed(1)}h`;
    return `${(s / 86400).toFixed(1)}d`;
  };
  const until = (t) => {
    if (!t) return "—";
    const s = t - Date.now() / 1000;
    return s <= 0 ? "due" : "in " + human(s);
  };

  function spark(values) {
    const v = (values || []).filter((x) => x != null);
    if (v.length < 2) return '<span class="dim small">—</span>';
    const w = 90, h = 24, max = Math.max(100, ...v), min = 0;
    const pts = v.map((x, i) => `${(i / (v.length - 1)) * w},${h - ((x - min) / (max - min)) * (h - 2) - 1}`).join(" ");
    const last = v[v.length - 1], first = v[0];
    const col = last > first ? "var(--err)" : last < first ? "var(--ok)" : "var(--muted)";
    return `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" class="sparkline" aria-label="Risk score trend"><polyline points="${pts}" fill="none" stroke="${col}" stroke-width="1.6"/></svg>`;
  }

  function sevCounts(o) {
    return `<div class="row" style="gap:4px">${SEV.map((k) => (o?.[k] ? `<span class="sev ${k}">${o[k]}</span>` : "")).join("") || '<span class="dim small">none open</span>'}</div>`;
  }

  // ============================================================ overview
  async function viewMonitoring() {
    stop();
    const { api, esc, crumbs, ago } = S();
    crumbs("<b>Monitoring</b>");
    const o = await api("/api/monitoring/overview");
    const admin = can("admin");
    document.getElementById("top-actions").innerHTML = admin ? `<button class="btn primary" id="mon-new">New monitor</button>` : "";
    const view = document.getElementById("view");
    const tot = SEV.reduce((n, k) => n + (o.open_by_severity[k] || 0), 0);
    view.innerHTML = `
      <div style="margin-bottom:18px"><h1 class="page">Continuous monitoring</h1>
        <div class="sub">Scheduled scans track each finding across runs: new, persisting, fixed, regressed or risk-accepted.</div></div>
      <div id="mon-form"></div>
      <div class="kpis" style="grid-template-columns:repeat(4,1fr) repeat(3,1fr)">
        ${SEV.map((k) => `<div class="card kpi"><div class="l"><i class="sw" style="background:var(--${k})"></i>Open ${k}</div><div class="v">${o.open_by_severity[k] || 0}</div></div>`).join("")}
        <div class="card kpi"><div class="l">New · 7 days</div><div class="v">${o.new_7d}</div></div>
        <div class="card kpi"><div class="l">Fixed · 7 days</div><div class="v" style="color:var(--ok)">${o.fixed_7d}</div></div>
        <div class="card kpi"><div class="l">Mean time to fix</div><div class="v">${human(o.mttr_s)}</div><div class="small dim">${o.mttr_n} fixed · 90 days</div></div>
      </div>
      <div class="card"><div class="card-h"><h2>Monitors</h2><span class="muted small">${o.monitors.length} · ${tot} open findings · ${o.accepted} risk-accepted</span></div>
        ${o.monitors.length ? `<table class="tbl"><thead><tr><th>Monitor</th><th>Schedule</th><th>Last run</th><th>Grade</th><th>Open</th><th>Risk trend</th><th>Next run</th><th></th></tr></thead><tbody>
        ${o.monitors.map((m) => `<tr class="click" data-mon="${esc(m.id)}">
          <td><div style="font-weight:500">${esc(m.name)}</div><div class="furl">${esc(m.target)}</div></td>
          <td class="small">${m.enabled ? esc(ivl(m.interval_minutes)) : '<span class="tag">paused</span>'}</td>
          <td>${m.running ? S().pill("running") : m.last_status ? S().pill(m.last_status) : '<span class="dim small">never</span>'}<div class="small dim">${m.last_run ? ago(m.last_run) : ""}</div></td>
          <td>${m.last_summary?.grade ? `<span class="grade ${esc(m.last_summary.grade)}" style="width:28px;height:28px;font-size:14px;border-radius:7px">${esc(m.last_summary.grade)}</span>` : "—"}</td>
          <td>${sevCounts(m.open)}</td><td>${spark(m.trend)}</td>
          <td class="small muted">${m.enabled ? until(m.next_run) : "—"}</td>
          <td style="text-align:right">${can("member") ? `<button class="btn ghost" data-run="${esc(m.id)}" ${m.running ? "disabled" : ""}>Run now</button>` : ""}</td></tr>`).join("")}</tbody></table>`
          : `<div class="empty">No monitors yet.${admin ? " Create one to scan a target on a schedule and get alerted on new or regressed vulnerabilities." : ""}</div>`}</div>
      <div class="card" style="margin-top:16px"><div class="card-h"><h2>Alert channels</h2><div class="grow"></div>${admin ? `<button class="btn" id="ch-new">Add channel</button>` : ""}</div>
        <div id="ch-form"></div>
        ${o.channels.length ? `<table class="tbl"><thead><tr><th>Channel</th><th>Type</th><th>Triggers</th><th>Min. severity</th><th>Last delivery</th><th></th></tr></thead><tbody>
          ${o.channels.map((c) => `<tr><td style="font-weight:500">${esc(c.name)}<div class="furl">${esc(c.url_hint || "")}</div></td><td><span class="tag">${esc(c.kind)}</span></td>
            <td class="small">${c.events.map(esc).join(", ")}</td><td>${S().sev(c.min_severity)}</td>
            <td class="small">${c.last_delivery ? `${c.last_delivery.ok ? '<span class="okc">✓</span>' : '<span class="badc">✕</span>'} ${ago(c.last_delivery.ts)} ${c.last_delivery.http_status ? "· HTTP " + c.last_delivery.http_status : ""} ${c.last_delivery.error ? `<span class="dim">${esc(c.last_delivery.error)}</span>` : ""}` : '<span class="dim">never</span>'}</td>
            <td style="text-align:right">${admin ? `<button class="btn ghost" data-test="${esc(c.id)}">Send test</button><button class="btn ghost danger" data-chdel="${esc(c.id)}">Delete</button>` : ""}</td></tr>`).join("")}</tbody></table>`
          : `<div class="empty" style="padding:24px">No alert channels. Add a signed webhook or a Slack incoming webhook.</div>`}</div>`;
    document.getElementById("mon-new")?.addEventListener("click", () => monitorForm(o.channels));
    document.getElementById("ch-new")?.addEventListener("click", channelForm);
    view.onclick = async (e) => {
      const run = e.target.closest("[data-run]");
      if (run) { e.stopPropagation(); return runNow(run.dataset.run); }
      const t = e.target.closest("[data-test]");
      if (t) {
        t.disabled = true;
        const r = await S().api(`/api/monitoring/channels/${t.dataset.test}/test`, { method: "POST" }).catch((err) => ({ ok: false, error: err.message }));
        S().toast(r.ok ? `Delivered (HTTP ${r.http_status})` : `Failed: ${r.error || "HTTP " + r.http_status}`);
        return viewMonitoring();
      }
      const d = e.target.closest("[data-chdel]");
      if (d) {
        if (!confirm("Delete this alert channel? Monitors stop sending to it.")) return;
        await S().api(`/api/monitoring/channels/${d.dataset.chdel}`, { method: "DELETE" }).catch((err) => S().toast(err.message));
        return viewMonitoring();
      }
      const tr = e.target.closest("tr[data-mon]");
      if (tr) location.hash = `#/monitoring/${tr.dataset.mon}`;
    };
    if (o.monitors.some((m) => m.running)) poll = setTimeout(() => location.hash === "#/monitoring" && viewMonitoring(), 4000);
  }

  async function runNow(id) {
    try { await S().api(`/api/monitoring/monitors/${id}/run`, { method: "POST" }); S().toast("Run started"); }
    catch (e) { S().toast(e.message); }
    setTimeout(() => S().route(), 300);
  }

  function monitorForm(channels) {
    const { esc, api, toast } = S();
    const el = document.getElementById("mon-form");
    el.innerHTML = `<form class="card" id="mf" style="margin-bottom:16px"><div class="card-h"><h2>New monitor</h2><div class="grow"></div><button type="button" class="btn ghost" id="mf-x">${S().I.x}</button></div>
      <div class="card-b"><div class="adv-grid">
        <div><label class="lbl">Name</label><input class="inp" name="name" placeholder="Production web app" maxlength="120"></div>
        <div><label class="lbl">Target URL</label><input class="inp mono" name="target" placeholder="https://app.example.com" required></div>
        <div><label class="lbl">Schedule</label><select class="inp" name="interval">${INTERVALS.map(([v, l]) => `<option value="${v}" ${v === 1440 ? "selected" : ""}>${l}</option>`).join("")}</select></div>
        <div><label class="lbl">Alert on severity ≥</label><select class="inp" name="sev">${SEV.map((s) => `<option ${s === "high" ? "selected" : ""}>${s}</option>`).join("")}</select></div>
        <div><label class="lbl">Crawl depth / pages</label><div class="row"><input class="inp" name="depth" type="number" min="0" max="6" value="2"><input class="inp" name="pages" type="number" min="1" max="500" value="40"></div></div>
        <div><label class="lbl">Request budget</label><input class="inp" name="budget" type="number" min="50" max="20000" value="1500"></div>
      </div>
      <label class="lbl" style="margin-top:14px">Alert channels</label>
      <div class="modchips">${channels.map((c) => `<label class="chip"><input type="checkbox" name="ch" value="${esc(c.id)}"> ${esc(c.name)}</label>`).join("") || '<span class="dim small">No channels yet; add one below to receive alerts.</span>'}</div>
      <label class="auth-box check" style="margin-top:14px"><input type="checkbox" name="authorized" required><div><b>Authorization required.</b> I confirm this organization owns the target or has written permission for <b>recurring</b> automated security testing. Scans are non-destructive; POST form submission stays disabled for scheduled scans.</div></label>
      <div class="auth-err" id="mf-err"></div>
      <button class="btn accent" style="margin-top:6px">Create monitor &amp; run first scan</button></div></form>`;
    document.getElementById("mf-x").onclick = () => (el.innerHTML = "");
    document.getElementById("mf").onsubmit = async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      const body = { name: f.get("name") || "", target: f.get("target"), interval_minutes: +f.get("interval"), alert_min_severity: f.get("sev"),
        channel_ids: f.getAll("ch"), authorized: !!f.get("authorized"),
        config: { max_depth: +f.get("depth"), max_pages: +f.get("pages"), max_requests: +f.get("budget"), submit_forms: false } };
      try { const m = await api("/api/monitoring/monitors", { method: "POST", body: JSON.stringify(body) }); toast("Monitor created"); location.hash = `#/monitoring/${m.id}`; }
      catch (err) { document.getElementById("mf-err").textContent = err.message; }
    };
  }

  function channelForm() {
    const { api, esc } = S();
    const el = document.getElementById("ch-form");
    el.innerHTML = `<form class="card-b" id="cf" style="border-bottom:1px solid var(--line)"><div class="adv-grid">
      <div><label class="lbl">Type</label><select class="inp" name="kind"><option value="webhook">Signed webhook</option><option value="slack">Slack incoming webhook</option><option value="discord">Discord webhook</option><option value="teams">Microsoft Teams (webhook or Workflow)</option><option value="email">E-mail</option></select></div>
      <div><label class="lbl">Name</label><input class="inp" name="name" placeholder="SOC webhook" maxlength="80" required></div>
      <div><label class="lbl">Minimum severity</label><select class="inp" name="sev">${SEV.map((s) => `<option ${s === "high" ? "selected" : ""}>${s}</option>`).join("")}</select></div>
    </div>
    <label class="lbl" style="margin-top:12px" id="cf-url-l">URL (stored encrypted)</label><input class="inp mono" name="url" placeholder="https://hooks.example.com/cataphract" required autocomplete="off">
    <div class="modchips" style="margin-top:10px">${[["new", "New findings"], ["regressed", "Regressions"], ["fixed", "Fixed"], ["failed", "Scan failures"], ["exploited", "CVE now exploited (KEV)"]].map(([v, l]) =>
      `<label class="chip"><input type="checkbox" name="ev" value="${v}" ${v !== "fixed" ? "checked" : ""}> ${l}</label>`).join("")}</div>
    <div class="auth-err" id="cf-err"></div><button class="btn accent">Add channel</button><div id="cf-secret"></div></form>`;
    document.querySelector("#cf [name=kind]").onchange = (e) => {
      const email = e.target.value === "email";
      document.getElementById("cf-url-l").textContent = email ? "Recipients (comma-separated, stored encrypted)" : "URL (stored encrypted)";
      document.querySelector("#cf [name=url]").placeholder = email ? "soc@example.com, oncall@example.com" : "https://hooks.example.com/cataphract";
    };
    document.getElementById("cf").onsubmit = async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      try {
        const r = await api("/api/monitoring/channels", { method: "POST", body: JSON.stringify({ kind: f.get("kind"), name: f.get("name"), url: f.get("url"), min_severity: f.get("sev"), events: f.getAll("ev") }) });
        if (r.signing_secret) {
          document.getElementById("cf").innerHTML = `<div class="rem-box"><b>Webhook signing secret</b> (shown only once; store it now):
            <div class="code" style="margin-top:8px"><button type="button" class="btn ghost cp" data-copy>Copy</button><pre>${esc(r.signing_secret)}</pre></div>
            <div class="hint">Verify each request: <span class="mono">X-Cataphract-Signature = "sha256=" + HMAC_SHA256(secret, X-Cataphract-Timestamp + "." + raw_body)</span> and reject timestamps older than 5 minutes.</div>
            <button type="button" class="btn" style="margin-top:10px" id="cf-done">Done</button></div>`;
          document.getElementById("cf-done").onclick = viewMonitoring;
          document.querySelector("#cf [data-copy]").onclick = (ev) => navigator.clipboard?.writeText(ev.target.nextElementSibling.textContent).then(() => S().toast("Copied"));
        } else viewMonitoring();
      } catch (err) { document.getElementById("cf-err").textContent = err.message; }
    };
  }

  // ============================================================ monitor detail
  async function viewMonitor(id, openRun) {
    stop();
    const { api, esc, crumbs, ago, fmtTime, sev, toast } = S();
    let m;
    try { m = await api(`/api/monitoring/monitors/${id}`); } catch (e) { document.getElementById("view").innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
    crumbs(`<a href="#/monitoring">Monitoring</a> <span class="dim">/</span> <b>${esc(m.name)}</b>`);
    const admin = can("admin");
    document.getElementById("top-actions").innerHTML = `${can("member") ? `<button class="btn" id="md-run" ${m.running ? "disabled" : ""}>${m.running ? "Running…" : "Run now"}</button>` : ""}
      ${admin ? `<button class="btn" id="md-toggle">${m.enabled ? "Pause" : "Resume"}</button><button class="btn ghost danger" id="md-del">Delete</button>` : ""}`;
    const done = m.runs.filter((r) => r.status === "completed").slice().reverse();
    const counts = { open: 0, fixed: 0, accepted: 0 };
    m.findings.forEach((f) => (counts[f.status] = (counts[f.status] || 0) + 1));
    const view = document.getElementById("view");
    view.innerHTML = `
      <div class="scan-head"><div class="grow"><div class="row"><h1 class="page">${esc(m.name)}</h1>${m.running ? S().pill("running") : m.enabled ? '<span class="pill completed"><span class="d"></span>active</span>' : '<span class="pill cancelled"><span class="d"></span>paused</span>'}</div>
        <div class="sub mono">${esc(m.target)} · ${esc(ivl(m.interval_minutes))} · next ${m.enabled ? until(m.next_run) : "—"} · alerts ≥ ${esc(m.alert_min_severity)} · ${m.channel_ids.length} channel(s)</div></div></div>
      <div class="grid g-main">
        <div class="card"><div class="card-h"><h2>Risk score over time</h2><span class="muted small">${done.length} completed run(s)</span></div><div class="card-b">${trendChart(done)}</div></div>
        <div class="card"><div class="card-h"><h2>Finding lifecycle</h2></div><div class="card-b">
          <div class="lc"><div><b>${counts.open || 0}</b><span>open</span></div><div><b style="color:var(--ok)">${counts.fixed || 0}</b><span>fixed</span></div><div><b>${counts.accepted || 0}</b><span>accepted</span></div><div><b>${m.findings.reduce((n, f) => n + (f.reopened || 0), 0)}</b><span>regressions</span></div></div>
          <div class="small muted" style="margin-top:10px">A finding is marked <b>fixed</b> only when a completed scan, with the module that reports it, no longer observes it. Incomplete coverage leaves it open.</div></div></div>
      </div>
      <div class="card" style="margin-top:16px"><div class="card-h"><h2>Runs</h2></div>
        ${m.runs.length ? `<table class="tbl"><thead><tr><th>Started</th><th>Trigger</th><th>Status</th><th>Grade</th><th>Changes</th><th>Open after run</th><th>Duration</th><th></th></tr></thead><tbody>
        ${m.runs.map((r) => { const c = r.summary?.changes || {}; return `<tr class="click" data-runid="${esc(r.id)}"><td class="small">${fmtTime(r.started)}</td><td class="small muted">${esc(r.trigger || "")}</td>
          <td>${S().pill(r.status)}${r.summary?.error ? `<div class="small" style="color:var(--err)">${esc(r.summary.error)}</div>` : ""}</td><td class="mono">${esc(r.summary?.grade || "—")}</td>
          <td class="small">${r.status === "completed" ? `<span class="chg add">+${c.new || 0} new</span> <span class="chg reg">↺${c.regressed || 0}</span> <span class="chg fix">−${c.fixed || 0} fixed</span>${c.unverified ? ` <span class="dim">${c.unverified} unverified</span>` : ""}` : ""}</td>
          <td>${r.summary?.open_by_severity ? sevCounts(r.summary.open_by_severity) : ""}</td><td class="small muted">${r.summary?.duration_s != null ? r.summary.duration_s + "s" : ""}</td>
          <td style="text-align:right">${r.scan_id ? `<a href="#/scan/${esc(r.scan_id)}" class="small">scan →</a>` : ""}</td></tr>
          <tr class="run-diff" id="rd-${esc(r.id)}" hidden><td colspan="8"></td></tr>`; }).join("")}</tbody></table>` : '<div class="empty">No runs yet.</div>'}</div>
      <div class="card" style="margin-top:16px"><div class="card-h"><h2>Tracked findings</h2><span class="muted small">${m.findings.length}</span></div>
        ${m.findings.length ? `<table class="tbl"><thead><tr><th>Status</th><th>Severity</th><th>Finding</th><th>First seen</th><th>Last seen</th><th>Age / time to fix</th><th></th></tr></thead><tbody>
        ${m.findings.map((f) => `<tr><td><span class="tag lc-${esc(f.status)}">${esc(f.status)}</span>${f.reopened ? ` <span class="tag cls-bad" title="Regressed ${f.reopened}×">↺${f.reopened}</span>` : ""}</td>
          <td>${sev(f.severity || "info")}</td><td><div style="font-weight:500">${esc(f.title)}</div><div class="furl">${esc(f.url || "")}${f.parameter ? " · " + esc(f.parameter) : ""}</div>
            ${f.status === "accepted" ? `<div class="small dim">Accepted by ${esc(f.accepted_by)} until ${fmtTime(f.accepted_until)}: ${esc(f.accepted_reason)}</div>` : ""}</td>
          <td class="small muted">${ago(f.first_seen)}</td><td class="small muted">${ago(f.last_seen)}</td>
          <td class="small">${f.status === "fixed" ? `<span style="color:var(--ok)">fixed in ${human(f.fixed_at - f.first_seen)}</span>` : human(Date.now() / 1000 - f.first_seen)}</td>
          <td style="text-align:right;white-space:nowrap">${f.status === "open" && f.last_scan_id ? `<a class="btn ghost" href="#/scan/${esc(f.last_scan_id)}/findings">Investigate</a>` : ""}
            ${admin && f.status === "open" ? `<button class="btn ghost" data-accept="${esc(f.fingerprint)}">Accept risk</button>` : ""}
            ${admin && f.status === "accepted" ? `<button class="btn ghost" data-reopen="${esc(f.fingerprint)}">Reopen</button>` : ""}</td></tr>`).join("")}</tbody></table>`
          : '<div class="empty">Findings appear after the first completed run.</div>'}</div>`;
    document.getElementById("md-run")?.addEventListener("click", () => runNow(id));
    document.getElementById("md-toggle")?.addEventListener("click", async () => {
      await api(`/api/monitoring/monitors/${id}`, { method: "PUT", body: JSON.stringify({ enabled: !m.enabled }) }).catch((e) => toast(e.message));
      viewMonitor(id);
    });
    document.getElementById("md-del")?.addEventListener("click", async () => {
      if (!confirm(`Delete monitor “${m.name}” and its run history and finding lifecycle? Past scans are kept.`)) return;
      await api(`/api/monitoring/monitors/${id}`, { method: "DELETE" }).catch((e) => toast(e.message));
      location.hash = "#/monitoring";
    });
    view.onclick = async (e) => {
      const a = e.target.closest("[data-accept]");
      if (a) {
        const reason = prompt("Reason for accepting this risk (recorded in the audit log):");
        if (!reason) return;
        const days = Number(prompt("Accept for how many days? (1–365)", "90")) || 90;
        await api(`/api/monitoring/monitors/${id}/findings/${a.dataset.accept}/accept`, { method: "POST", body: JSON.stringify({ reason, days }) }).catch((err) => toast(err.message));
        return viewMonitor(id);
      }
      const ro = e.target.closest("[data-reopen]");
      if (ro) { await api(`/api/monitoring/monitors/${id}/findings/${ro.dataset.reopen}/reopen`, { method: "POST" }).catch((err) => toast(err.message)); return viewMonitor(id); }
      if (e.target.closest("a")) return;
      const tr = e.target.closest("tr[data-runid]");
      if (tr) toggleRun(id, tr.dataset.runid);
    };
    if (openRun) toggleRun(id, openRun);
    if (m.running || m.runs.some((r) => r.status === "running")) poll = setTimeout(() => location.hash.includes(id) && viewMonitor(id), 3000);
  }

  async function toggleRun(mid, rid) {
    const { api, esc, sev } = S();
    const row = document.getElementById(`rd-${rid}`);
    if (!row) return;
    if (!row.hidden) { row.hidden = true; return; }
    const r = await api(`/api/monitoring/monitors/${mid}/runs/${rid}`);
    const d = r.diff || {};
    const block = (k, label, cls) => (d[k] || []).length ? `<div class="dg"><h3 class="h4 ${cls}">${label} (${d[k].length})</h3>${d[k].map((f) =>
      `<div class="small">${sev(f.severity || "info")} ${esc(f.title)} <span class="furl">${esc(f.url || "")}</span>${f.from ? ` <span class="dim">was ${esc(f.from)}</span>` : ""}${f.time_to_fix_s != null ? ` <span class="dim">fixed after ${human(f.time_to_fix_s)}</span>` : ""}</div>`).join("")}</div>` : "";
    row.firstElementChild.innerHTML = `<div class="diffview">${block("new", "New", "c-add")}${block("regressed", "Regressed", "c-reg")}${block("fixed", "Fixed", "c-fix")}
      ${block("acceptance_expired", "Risk acceptance expired", "c-reg")}${block("severity_changed", "Severity changed", "")}${block("unverified", "Not observed, coverage incomplete (kept open)", "")}
      ${!Object.values(d).some((x) => x.length) ? '<div class="dim small">No changes.</div>' : ""}<div class="dim small">${(d.persisting || []).length} persisting · ${(d.accepted || []).length} accepted</div></div>`;
    row.hidden = false;
  }

  function trendChart(runs) {
    if (runs.length < 1) return '<div class="empty" style="padding:30px">Waiting for the first completed run.</div>';
    const W = 640, H = 180, P = 28;
    const xs = (i) => P + (runs.length === 1 ? (W - 2 * P) / 2 : (i / (runs.length - 1)) * (W - 2 * P));
    const ys = (v) => H - P - (v / 100) * (H - 2 * P);
    const maxOpen = Math.max(1, ...runs.map((r) => r.summary?.open_total || 0));
    const bars = runs.map((r, i) => { const h = ((r.summary?.open_total || 0) / maxOpen) * (H - 2 * P) * 0.6; return `<rect x="${xs(i) - 4}" y="${H - P - h}" width="8" height="${h}" rx="2" fill="var(--line-2)"><title>${r.summary?.open_total || 0} open</title></rect>`; }).join("");
    const pts = runs.map((r, i) => `${xs(i)},${ys(r.summary?.risk_score || 0)}`).join(" ");
    const dots = runs.map((r, i) => `<circle cx="${xs(i)}" cy="${ys(r.summary?.risk_score || 0)}" r="3.5" fill="var(--accent)"><title>${new Date(r.started * 1000).toLocaleString()} · risk ${r.summary?.risk_score} · grade ${r.summary?.grade}</title></circle>`).join("");
    const grid = [0, 50, 100].map((v) => `<line x1="${P}" x2="${W - P}" y1="${ys(v)}" y2="${ys(v)}" stroke="var(--line)"/><text x="4" y="${ys(v) + 4}" fill="var(--dim)" font-size="10">${v}</text>`).join("");
    return `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Risk score per run, bars show open findings">${grid}${bars}<polyline points="${pts}" fill="none" stroke="var(--accent)" stroke-width="2"/>${dots}</svg>
      <div class="small dim">Line: risk score (0–100). Bars: open findings after each run.</div>`;
  }

  window.CataphractMonitoring = { viewMonitoring, viewMonitor, stop };
})();
