/* Cataphract attack surface management views. All server-derived strings are escaped. */
(() => {
  "use strict";
  const S = () => window.Cataphract;
  const SEV = ["critical", "high", "medium", "low", "info"];
  const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  let poll = null;
  const stop = () => { if (poll) { clearTimeout(poll); poll = null; } };
  const can = (r) => ["viewer", "member", "admin", "owner"].indexOf(window.CataphractViews.role?.() || "viewer") >= ["viewer", "member", "admin", "owner"].indexOf(r);

  async function viewAsm() {
    stop();
    const { api, esc, crumbs, ago, toast } = S();
    crumbs("<b>Attack surface</b>");
    const doms = await api("/api/asm/domains");
    document.getElementById("top-actions").innerHTML = "";
    const tot = (k) => doms.reduce((n, d) => n + (Number(d.counts?.[k]) || 0), 0);
    const risk = (k) => doms.reduce((n, d) => n + (d.risk_counts?.[k] || 0), 0);
    const view = document.getElementById("view");
    view.innerHTML = `
      <div style="margin-bottom:18px"><h1 class="page">Attack surface</h1>
        <div class="sub">Continuously discover hosts and services under domains you own: Certificate Transparency, DNS, TLS certificates and safe TCP probes.</div></div>
      <div class="kpis" style="grid-template-columns:repeat(5,1fr)">
        <div class="card kpi"><div class="l">Domains</div><div class="v">${doms.length}</div></div>
        <div class="card kpi"><div class="l">Live hosts</div><div class="v">${tot("hosts")}</div></div>
        <div class="card kpi"><div class="l">Services</div><div class="v">${tot("services")}</div></div>
        <div class="card kpi"><div class="l"><i class="sw" style="background:var(--critical)"></i>Critical risks</div><div class="v">${risk("critical")}</div></div>
        <div class="card kpi"><div class="l"><i class="sw" style="background:var(--high)"></i>High risks</div><div class="v">${risk("high")}</div></div>
      </div>
      ${can("admin") ? `<form class="card" id="add-dom" style="margin-bottom:16px"><div class="card-b row"><input class="inp mono" name="domain" placeholder="example.com" required style="flex:1">
        <button class="btn primary">Add domain</button></div></form>` : ""}
      <div class="grid">${doms.map((d) => `<div class="card"><div class="card-h"><h2 class="mono">${esc(d.domain)}</h2>
          ${d.verified ? `<span class="tag cls-ok">verified · ${esc(d.method)}</span>` : '<span class="tag cls-warn">unverified</span>'}
          ${d.running ? S().pill("running") : ""}<div class="grow"></div>
          ${d.verified ? `<span class="small muted">${d.last_run ? "last discovery " + ago(d.last_run) : "never discovered"}</span><a class="btn" href="#/asm/${esc(d.id)}">Open</a>` : ""}
          ${can("admin") ? `<button class="btn ghost danger" data-del="${esc(d.id)}">Remove</button>` : ""}</div>
        <div class="card-b">${d.verified ? `<div class="row" style="gap:18px;flex-wrap:wrap"><span><b>${Number(d.counts?.hosts) || 0}</b> <span class="muted small">hosts</span></span>
            <span><b>${Number(d.counts?.services) || 0}</b> <span class="muted small">services</span></span>
            ${SEV.slice(0, 4).map((k) => (d.risk_counts?.[k] ? `<span class="sev ${k}">${d.risk_counts[k]} ${k}</span>` : "")).join("")}</div>`
          : `<div class="small">Prove you control <b class="mono">${esc(d.domain)}</b> before Cataphract enumerates or probes anything under it. Use either method:</div>
            <div class="grid g-2" style="margin-top:10px">
              <div class="rem-box small"><b>DNS TXT record</b><dl class="kv" style="margin-top:6px"><dt>Name</dt><dd>${esc(d.instructions.dns.name)}</dd><dt>Value</dt><dd>${esc(d.instructions.dns.value)}</dd></dl></div>
              <div class="rem-box small"><b>HTTPS file</b><dl class="kv" style="margin-top:6px"><dt>URL</dt><dd>${esc(d.instructions.http.url)}</dd><dt>Content</dt><dd>${esc(d.instructions.http.content)}</dd></dl></div>
            </div>
            ${can("admin") ? `<div class="row" style="margin-top:10px"><button class="btn accent" data-verify="${esc(d.id)}">Verify now</button>
              ${d.instructions.dev_attestation ? `<button class="btn ghost" data-dev="${esc(d.id)}">Self-attest (development instance)</button>` : ""}</div>` : ""}`}</div></div>`).join("")
        || '<div class="card"><div class="empty">Add a domain you own to start mapping its attack surface.</div></div>'}</div>`;
    document.getElementById("add-dom")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try { await api("/api/asm/domains", { method: "POST", body: JSON.stringify({ domain: new FormData(e.target).get("domain") }) }); viewAsm(); }
      catch (err) { toast(err.message); }
    });
    view.onclick = async (e) => {
      const v = e.target.closest("[data-verify],[data-dev]");
      if (v) {
        v.disabled = true;
        try {
          await api(`/api/asm/domains/${v.dataset.verify || v.dataset.dev}/verify`, { method: "POST", body: JSON.stringify({ dev_attestation: !!v.dataset.dev }) });
          toast("Domain verified");
        } catch (err) { toast(err.message); }
        return viewAsm();
      }
      const del = e.target.closest("[data-del]");
      if (del && confirm("Remove this domain and its asset inventory?")) {
        await api(`/api/asm/domains/${del.dataset.del}`, { method: "DELETE" }).catch((err) => toast(err.message));
        viewAsm();
      }
    };
    if (doms.some((d) => d.running)) poll = setTimeout(() => location.hash === "#/asm" && viewAsm(), 3000);
  }

  async function viewDomain(id) {
    stop();
    const { api, esc, crumbs, ago, fmtTime, toast, sev } = S();
    let d;
    try { d = await api(`/api/asm/domains/${id}`); } catch (e) { document.getElementById("view").innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
    crumbs(`<a href="#/asm">Attack surface</a> <span class="dim">/</span> <b class="mono">${esc(d.domain)}</b>`);
    document.getElementById("top-actions").innerHTML = can("member") ? `<button class="btn primary" id="disc" ${d.running ? "disabled" : ""}>${d.running ? "Discovering…" : "Run discovery"}</button>` : "";
    const hosts = d.assets.filter((a) => a.kind === "host").sort((a, b) => (b.data.ips.length > 0) - (a.data.ips.length > 0) || a.value.localeCompare(b.value));
    const services = d.assets.filter((a) => a.kind === "service");
    const risks = d.assets.flatMap((a) => a.risks).sort((a, b) => RANK[b.severity] - RANK[a.severity]);
    const lastRun = d.runs.find((r) => r.status === "completed");
    const newVals = new Set((lastRun?.changes?.new_assets || []).map((a) => a.value));
    const s = d.settings || {};
    const view = document.getElementById("view");
    view.innerHTML = `
      <div class="scan-head"><div class="grow"><div class="row"><h1 class="page mono">${esc(d.domain)}</h1><span class="tag cls-ok">verified · ${esc(d.method)}</span>${d.running ? S().pill("running") : ""}</div>
        <div class="sub">${s.interval_hours ? `Re-discovers every ${s.interval_hours}h` : "Manual discovery only"} · ${d.last_run ? "last run " + ago(d.last_run) : "never run"} · sources: ${[s.use_ct && "Certificate Transparency", s.use_wordlist && "DNS wordlist", "TLS SANs", (s.seeds || []).length && "seeds"].filter(Boolean).join(", ")}</div></div></div>
      ${d.running ? `<div class="card progress-card"><div class="bar indet"><i style="width:100%"></i></div><div class="console job-log" style="height:140px;margin-top:10px">${(d.runs[0]?.log || []).map((l) => `<div class="ln"><span class="t"></span><span class="m">asm</span><span class="x">${esc(l)}</span></div>`).join("")}</div></div>` : ""}
      <div class="kpis" style="grid-template-columns:repeat(6,1fr)">
        <div class="card kpi"><div class="l">Hosts</div><div class="v">${hosts.length}</div><div class="small dim">${hosts.filter((h) => h.data.ips.length).length} resolving</div></div>
        <div class="card kpi"><div class="l">Services</div><div class="v">${services.length}</div></div>
        ${SEV.slice(0, 4).map((k) => `<div class="card kpi"><div class="l"><i class="sw" style="background:var(--${k})"></i>${k}</div><div class="v">${risks.filter((r) => r.severity === k).length}</div></div>`).join("")}
      </div>
      <div class="card"><div class="card-h"><h2>Exposure risks</h2><span class="small muted">${risks.length}</span></div>
        ${risks.length ? `<table class="tbl"><thead><tr><th>Severity</th><th>Risk</th><th>Asset</th><th>Remediation</th></tr></thead><tbody>
          ${risks.map((r) => `<tr><td>${sev(r.severity)}</td><td><div style="font-weight:500">${esc(r.title)}</div><div class="small dim">${esc(r.detail)}</div></td>
            <td class="mono small">${esc(r.target)}</td><td class="small">${esc(r.fix)}</td></tr>`).join("")}</tbody></table>` : '<div class="empty" style="padding:24px">No exposure risks detected.</div>'}</div>
      <div class="card" style="margin-top:16px"><div class="card-h"><h2>Hosts &amp; services</h2></div>
        ${hosts.length ? `<table class="tbl"><thead><tr><th>Host</th><th>Resolves to</th><th>Open ports</th><th>Web</th><th>Found via</th><th>First seen</th><th></th></tr></thead><tbody>
          ${hosts.map((h) => { const web = h.data.web || []; const url = web.find((w) => w.status)?.url; return `<tr><td class="mono small">${esc(h.value)}${newVals.has(h.value) ? ' <span class="tag cls-warn">new</span>' : ""}${h.data.cdn ? ' <span class="tag">CDN</span>' : ""}
            ${h.data.cname?.length ? `<div class="dim small">CNAME ${esc(h.data.cname.join(", "))}</div>` : ""}</td>
            <td class="mono small">${h.data.ips.length ? esc(h.data.ips.slice(0, 3).join(", ")) : `<span class="dim">${h.data.nxdomain ? "NXDOMAIN" : "—"}</span>`}${h.data.blocked ? `<div class="small" style="color:var(--warn)">${esc(h.data.blocked)}</div>` : ""}</td>
            <td>${(h.data.ports || []).map((p) => `<span class="tag mono">${p}</span>`).join(" ") || '<span class="dim small">none</span>'}</td>
            <td class="small">${web.map((w) => `<div>${esc(String(w.port))} <span class="mono">${esc(String(w.status))}</span> ${esc(w.title || "")} <span class="dim">${esc(w.server || "")} ${esc((w.tech || []).join(", "))}</span></div>`).join("")}</td>
            <td class="small muted">${esc(h.sources.join(", "))}</td><td class="small muted">${ago(h.first_seen)}</td>
            <td style="text-align:right">${url && can("member") ? `<button class="btn ghost" data-scan="${esc(url)}">Scan</button>` : ""}</td></tr>`; }).join("")}</tbody></table>`
          : '<div class="empty">No assets yet. Run discovery.</div>'}</div>
      <div class="grid g-2" style="margin-top:16px">
        <div class="card"><div class="card-h"><h2>Discovery runs</h2></div>
          ${d.runs.length ? `<table class="tbl"><tbody>${d.runs.map((r) => `<tr><td class="small">${fmtTime(r.started)}</td><td>${S().pill(r.status)}</td>
            <td class="small">${r.status === "completed" ? `<span class="chg add">+${r.summary.new_assets} assets</span> <span class="chg fix">−${r.summary.gone_assets} gone</span> <span class="chg reg">${r.summary.new_risks} new risks</span>${(r.summary.incomplete || []).map((i) => `<div style="color:var(--warn)">Not completed: ${esc(i.part)} (${esc(i.reason)}). No asset was marked gone.</div>`).join("")}` : esc(r.summary?.error || "")}</td></tr>`).join("")}</tbody></table>` : '<div class="empty" style="padding:20px">No runs yet.</div>'}</div>
        <form class="card" id="asm-settings"><div class="card-h"><h2>Settings</h2></div><div class="card-b">
          <div class="adv-grid" style="grid-template-columns:1fr 1fr">
            <div><label class="lbl">Re-discover every</label><select class="inp" name="interval_hours" ${can("admin") ? "" : "disabled"}>${[[0, "manual only"], [24, "24 hours"], [168, "7 days"]].map(([v, l]) => `<option value="${v}" ${Number(s.interval_hours) === v ? "selected" : ""}>${l}</option>`).join("")}</select></div>
            <div><label class="lbl">Alert on risks ≥</label><select class="inp" name="alert_min_severity">${["critical", "high", "medium", "low"].map((v) => `<option ${s.alert_min_severity === v ? "selected" : ""}>${v}</option>`).join("")}</select></div>
          </div>
          <label class="check" style="margin-top:10px"><input type="checkbox" name="use_ct" ${s.use_ct ? "checked" : ""}><div class="small">Certificate Transparency (sends only <span class="mono">${esc(d.domain)}</span> to crt.sh)</div></label>
          <label class="check" style="margin-top:6px"><input type="checkbox" name="use_wordlist" ${s.use_wordlist ? "checked" : ""}><div class="small">DNS wordlist (${70} common names)</div></label>
          <label class="lbl" style="margin-top:10px">Ports (TCP connect only)</label><input class="inp mono" name="ports" value="${esc((s.ports || []).join(","))}">
          <label class="lbl" style="margin-top:10px">Extra in-scope hostnames</label><input class="inp mono" name="seeds" value="${esc((s.seeds || []).join(","))}" placeholder="api.${esc(d.domain)}">
          <label class="lbl" style="margin-top:10px">Alert channel IDs</label><input class="inp mono" name="channel_ids" value="${esc((s.channel_ids || []).join(","))}" placeholder="from Monitoring → Alert channels">
          ${can("admin") ? '<button class="btn" style="margin-top:12px">Save settings</button>' : ""}</div></form>
      </div>`;
    document.getElementById("disc")?.addEventListener("click", async () => {
      try { await api(`/api/asm/domains/${id}/discover`, { method: "POST" }); toast("Discovery started"); } catch (e) { toast(e.message); }
      viewDomain(id);
    });
    document.getElementById("asm-settings").onsubmit = async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      const list = (k) => String(f.get(k) || "").split(",").map((x) => x.trim()).filter(Boolean);
      try {
        await api(`/api/asm/domains/${id}`, { method: "PUT", body: JSON.stringify({ interval_hours: +f.get("interval_hours"), alert_min_severity: f.get("alert_min_severity"),
          use_ct: !!f.get("use_ct"), use_wordlist: !!f.get("use_wordlist"), ports: list("ports").map(Number), seeds: list("seeds"), channel_ids: list("channel_ids") }) });
        toast("Saved");
      } catch (err) { toast(err.message); }
      viewDomain(id);
    };
    view.onclick = (e) => {
      const b = e.target.closest("[data-scan]");
      if (b) { S().state.prefill = { target: b.dataset.scan }; location.hash = "#/new"; }
    };
    if (d.running) poll = setTimeout(() => location.hash.includes(id) && viewDomain(id), 2500);
  }

  window.CataphractAsm = { viewAsm, viewDomain, stop };
})();
