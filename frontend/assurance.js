/* Cataphract: control effectiveness, attack chains and finding verification (scan view).
   All server-derived strings are escaped through Cataphract.esc. */
(() => {
  "use strict";
  const S = () => window.Cataphract;

  const STATE = {
    bypassed: ["Bypassed", "An attack got through this defence, with evidence."],
    absent: ["Absent", "Looked for and not there."],
    weak: ["Weak", "Present but misconfigured."],
    present: ["Present", "Observed; its effectiveness was not attacked in this scan."],
    not_testable: ["Not testable", "This scan could not assess it."],
    correct: ["Correct", "Configuration inspected and correct; nothing attacked it."],
    tested: ["Held under test", "Attacked in this scan and it held."],
  };
  const VER = {
    reproduced: ["Reproduced", "Replayed once at the end of the scan; the same indicator came back."],
    repeated_in_test: ["Repeated in test", "The check itself repeats its comparison before reporting."],
    single_observation: ["Single observation", "Seen once with evidence; not replayed."],
    not_reproduced: ["Not reproduced", "The indicator did not come back when replayed; downgraded to potential."],
    indicator: ["Indicator", "A signal that needs manual verification."],
  };

  function stateChip(st) {
    const { esc } = S();
    const [label, tip] = STATE[st] || [st, ""];
    return `<span class="ctl-state ${esc(st)}" title="${esc(tip)}">${esc(label)}</span>`;
  }

  /** Controls tab: one row per defence, worst first, with the tests that were run against it. */
  function renderControls(body, d) {
    const { esc } = S();
    const c = d.extra?.controls;
    if (!c) {
      body.innerHTML = `<div class="card"><div class="empty">Control effectiveness is recorded for web scans finished with this version of Cataphract.
        ${d.status === "completed" ? "Rescan to see which defences held and which were bypassed." : "It appears when the scan finishes."}</div></div>`;
      return;
    }
    const counts = c.counts || {};
    const order = ["bypassed", "absent", "weak", "present", "not_testable", "correct", "tested"];
    body.innerHTML = `
      <div class="card" style="margin-bottom:16px"><div class="card-b">
        <p class="small muted" style="margin:0 0 10px">A finding says something is wrong. This view says what each defence did when Cataphract tested it:
          <b>held</b>, <b>bypassed</b>, or could not be tested. Nothing is marked held unless the test that would have caught the failure actually ran.</p>
        <div class="ctl-counts">${order.filter((k) => counts[k]).map((k) => `<span>${stateChip(k)} <b>${counts[k]}</b></span>`).join("")}</div></div></div>
      <div class="card"><table class="tbl ctl-tbl"><thead><tr><th>Defence</th><th>State</th><th>What Cataphract observed</th><th>Tests</th></tr></thead><tbody>
      ${c.controls.map((x) => {
        const first = (d.findings || []).find((y) => y.fingerprint === (x.findings || [])[0]);
        const detail = first && (x.detail || "").startsWith(first.title) ? (x.detail || "").slice(first.title.length).trim() : (x.detail || "");
        return `<tr>
        <td><b>${esc(x.name)}</b></td><td>${stateChip(x.state)}</td>
        <td class="small">${esc(detail)}${(x.findings || []).length ? `<div class="small" style="${detail ? "margin-top:4px" : ""}">${x.findings.map((fp) => {
          const f = (d.findings || []).find((y) => y.fingerprint === fp);
          return f ? `<a href="#" data-fid="${esc(f.id)}">${esc(f.title)}</a>` : "";
        }).filter(Boolean).join(" · ")}</div>` : ""}</td>
        <td class="small">${(x.tests || []).length ? `<details><summary class="muted">${x.tests.length} test${x.tests.length > 1 ? "s" : ""}</summary><ul class="ctl-tests">${x.tests.map((t) =>
          `<li><span class="mono">${esc(t.name || t.form || t.point || "")}</span>${t.path ? ` <span class="dim">${esc(t.path)}</span>` : ""} → <b class="ctl-r ${esc(t.result)}">${esc(t.result)}</b>${t.detail ? `<div class="dim">${esc(t.detail)}</div>` : ""}</li>`).join("")}</ul></details>` : '<span class="dim">—</span>'}</td></tr>`;
      }).join("")}
      </tbody></table></div>`;
  }

  function chainCard(c, d) {
    const { esc, sev } = S();
    const byFp = {};
    (d.findings || []).forEach((f) => { if (f.fingerprint) byFp[f.fingerprint] = f; });
    return `<div class="card ap-path ${c.status === "confirmed" ? "proven" : "inferred"}" style="margin-bottom:14px"><div class="card-h">
        <span class="ap-status ${c.status === "confirmed" ? "proven" : "inferred"}">${c.status === "confirmed" ? "Every step evidenced" : "Hypothesis"}</span>${sev(c.severity)}<h2>${esc(c.title)}</h2>
        ${c.escalates ? '<span class="tag" title="The chain is more severe than any single link">escalates</span>' : ""}</div>
      <div class="card-b"><p style="margin:0 0 12px">${esc(c.impact)}</p><ol class="ap-steps">${c.steps.map((s) => {
        const f = s.finding ? byFp[s.finding] : null;
        const cls = s.status === "confirmed" ? "ok" : s.status === "hypothesis" ? "skip" : "fail";
        return `<li class="ap-step ${cls}"><span class="ap-dot">${s.status === "confirmed" ? "✓" : s.status === "hypothesis" ? "?" : "!"}</span><div>
          <div class="row" style="gap:8px"><span class="tchip">${esc(s.status === "hypothesis" ? "hypothesis" : s.status === "confirmed" ? "confirmed finding" : "potential finding")}</span><b>${esc(s.title)}</b></div>
          <div class="small muted" style="margin-top:3px">${esc(s.detail)}${f ? ` · <a href="#" data-fid="${esc(f.id)}">open finding</a>` : ""}</div></div></li>`;
      }).join("")}</ol>
        <div class="hint" style="margin-top:10px"><b>Fix first:</b> ${esc(c.fix_first)}</div>
        ${c.validate_with === "attack_path" && c.status !== "confirmed" ? '<div class="small muted" style="margin-top:8px">Attack-path validation (Attack paths tab, Professional) can prove this chain end to end.</div>' : ""}</div></div>`;
  }

  /** Attack chains tab: correlation of this scan's findings (no extra requests). */
  function renderChains(body, d) {
    const chains = d.extra?.chains;
    if (!chains) {
      body.innerHTML = `<div class="card"><div class="empty">${d.status === "completed" ? "No chain analysis is stored for this scan (it predates attack-chain correlation, or your plan does not include it). Rescan to correlate." : "Chains are correlated when the scan finishes."}</div></div>`;
      return;
    }
    if (!chains.length) {
      body.innerHTML = `<div class="card"><div class="empty">No combination of this scan's findings forms a known attack chain.</div></div>`;
      return;
    }
    body.innerHTML = `<p class="small muted" style="margin:0 0 14px">Findings that are modest alone can combine into a serious attack. Each step is either a finding from this scan (with its own status)
      or a clearly marked hypothesis, usually a victim action Cataphract never performs. A hypothesis chain is never rated critical.</p>` + chains.map((c) => chainCard(c, d)).join("");
  }

  /** Attack simulation tab: the application model, confirmed authorization failures and ranked paths. */
  function renderSimulation(body, d) {
    const { esc, sev } = S();
    const sim = d.extra?.simulation;
    if (!sim) {
      body.innerHTML = `<div class="card"><div class="empty">${d.status === "completed" ? "No attack simulation is stored for this scan. It runs on web scans when your plan includes attack surface mapping; confirming authorization flaws (IDOR, privilege escalation) also needs test identities and the Attack simulation capability." : "Attack simulation runs when the scan finishes."}</div></div>`;
      return;
    }
    const m = sim.model || {}, c = m.counts || {};
    const modelCard = `<div class="card" style="margin-bottom:14px"><div class="card-h"><h2>Application model</h2></div>
      <div class="card-b"><p class="small muted" style="margin:0 0 10px">Built from this scan — route templates, object resources, roles, authentication mechanisms and trust boundaries — so attacks are reasoned about in context. </p>
      <div class="row" style="gap:18px;flex-wrap:wrap">
        <div><div class="big">${c.routes || 0}</div><div class="small muted">routes</div></div>
        <div><div class="big">${c.object_routes || 0}</div><div class="small muted">object resources</div></div>
        <div><div class="big">${c.admin_routes || 0}</div><div class="small muted">admin routes</div></div>
        <div><div class="big">${c.identities || 0}</div><div class="small muted">identities</div></div>
      </div>
      <div class="small muted" style="margin-top:10px">Auth: ${(m.auth_mechanisms || []).map(esc).join(", ") || "—"} · Roles: ${(m.roles || []).map(esc).join(", ") || "—"}</div>
      <div class="small muted" style="margin-top:4px">Trust boundaries: ${(m.boundaries || []).map((b) => esc(b.name)).join(" · ") || "—"}</div></div></div>`;

    const ic = sim.identity_crawl, rm = sim.role_matrix || { roles: [], rows: [] };
    const cell = { all: "opens", some: "some accounts", none: "no", unknown: "—" };
    const accessCard = ic ? `<div class="card" style="margin-bottom:14px"><div class="card-h"><h2>Role matrix</h2></div>
      <div class="card-b"><p class="small muted" style="margin:0 0 8px">${Number(ic.pages) || 0} pages were loaded as every test identity. ${(ic.new_routes || []).length} route${(ic.new_routes || []).length === 1 ? " was" : "s were"} not reached by the scan's own session. ${rm.rows.length ? "Listed: pages the identities do not see alike, and pages an access rule covers." : "Every identity saw the same pages."}</p>
      ${rm.rows.length ? `<div style="overflow-x:auto"><table class="mini"><thead><tr><th>route</th>${rm.roles.map((r) => `<th>${esc(r)}</th>`).join("")}<th>linked for</th><th>access rule</th></tr></thead><tbody>
      ${rm.rows.map((a) => `<tr><td class="mono small">${esc(a.route)}${(ic.new_routes || []).includes(a.route) ? ' <span class="tag">new</span>' : ""}</td>${rm.roles.map((r) => `<td${(a.outside_rule || []).includes(r) ? ' style="color:var(--crit);font-weight:600"' : ""}>${esc(cell[a.access[r]] || "—")}${(a.outside_rule || []).includes(r) ? " (outside the rule)" : ""}</td>`).join("")}<td>${(a.shown || []).map(esc).join(", ") || "—"}</td><td>${a.rule ? a.rule.map(esc).join(", ") : '<span class="dim">none</span>'}</td></tr>`).join("")}
      </tbody></table></div>${rm.omitted ? `<p class="small muted">${Number(rm.omitted)} more rows not shown.</p>` : ""}` : ""}</div></div>` : "";

    const paths = (sim.paths || []).map((p) => `<div class="card ap-path proven" style="margin-bottom:10px"><div class="card-h">
        <span class="ap-status proven">score ${p.score}</span><h2>${esc(p.title)}</h2></div>
      <div class="card-b"><div class="small"><b>${esc(p.entry)}</b> → ${esc(p.goal)} <span class="muted">(${esc(p.boundary)})</span></div>
      <div class="small muted" style="margin-top:4px">${esc(p.detail)} · ${p.evidence_steps} recorded request(s)</div></div></div>`).join("");

    const confirmed = (sim.confirmed || []).map((r) => {
      const o = r.outcome, h = r.hypothesis;
      return `<div class="card ap-path proven" style="margin-bottom:10px"><div class="card-h">
        <span class="ap-status proven">confirmed</span><h2>${esc(h.title)}</h2></div>
        <div class="card-b"><p style="margin:0 0 8px">${esc(o.detail)}</p>
        <table class="mini"><thead><tr><th>identity</th><th>request</th><th>status</th><th>bytes</th></tr></thead><tbody>
        ${(o.evidence || []).map((e) => `<tr><td>${esc(e.identity)}</td><td class="mono small">${esc(e.method)} ${esc(e.url)}</td><td>${esc(e.status)}</td><td>${esc(e.length)}</td></tr>`).join("")}
        </tbody></table></div></div>`;
    }).join("");

    const hypo = (sim.hypothetical || []).map((r) => `<li class="small muted">${esc(r.hypothesis.title)} — <b>${esc(r.outcome.result)}</b>: ${esc(r.outcome.detail)}</li>`).join("");
    const skippedMsg = { budget: "Live probing was skipped: the scan's request budget was spent before the simulation ran. Rescan with a larger budget.",
      no_identities: "No test identities were configured, so only the surface model was built." }[sim.skipped] || "";
    const notes = [skippedMsg, ...(sim.notes || [])].filter(Boolean);
    const notesCard = notes.length ? `<div class="card" style="margin-bottom:14px"><div class="card-h"><h2>Not tested</h2></div><div class="card-b"><ul style="margin:0">${notes.map((n) => `<li class="small">${esc(n)}</li>`).join("")}</ul></div></div>` : "";
    const reg = sim.regression;
    const regState = { regression: "still present", fixed: "fixed", inconclusive: "inconclusive" };
    const regCard = reg && (reg.results || []).length ? `<div class="card" style="margin-bottom:14px"><div class="card-h"><h2>Regression check</h2>
        <span class="small muted">${reg.previous_scan ? `re-tested from <a href="#/scan/${esc(reg.previous_scan)}">the previous scan</a>` : "re-tested from the previous scan"}</span></div>
      <div class="card-b"><p class="small muted" style="margin:0 0 8px">Each authorization failure the previous scan of this asset confirmed was replayed with the same probe:
        <b>${Number(reg.regressions) || 0}</b> still present, <b>${Number(reg.fixed) || 0}</b> fixed, <b>${Number(reg.inconclusive) || 0}</b> inconclusive.</p>
      <table class="mini"><thead><tr><th>issue</th><th>route</th><th>result</th></tr></thead><tbody>
      ${reg.results.map((x) => `<tr><td>${esc(x.title)}</td><td class="mono small">${esc(x.route)}</td><td>${esc(regState[x.state] || x.state)}</td></tr>`).join("")}
      </tbody></table></div></div>` : "";

    body.innerHTML = `<p class="small muted" style="margin:0 0 14px">The engine derives prioritised attack hypotheses from the application model and confirms or refutes each with deterministic, read-only, origin-pinned probes. Confirmed results are proven with the recorded requests shown; hypotheses that were not confirmed are listed separately and are never presented as findings.</p>
      ${modelCard}
      ${accessCard}
      ${notesCard}
      ${regCard}
      ${sim.paths && sim.paths.length ? `<h2 class="sec">Prioritised attack paths</h2>${paths}` : ""}
      ${confirmed ? `<h2 class="sec">Confirmed (evidence-backed)</h2>${confirmed}`
        : sim.skipped ? ""  /* the "Not tested" card above already says why nothing was probed */
        : `<div class="card"><div class="empty">No authorization failure was confirmed by live probing.</div></div>`}
      ${hypo ? `<h2 class="sec">Probed but not confirmed</h2><ul>${hypo}</ul>` : ""}`;
  }

  /** Overview card: defences and chains at a glance. */
  function overviewCard(d) {
    const { esc } = S();
    const c = d.extra?.controls, ch = d.extra?.chains;
    if (!c && !ch) return "";
    const top = (ch || []).slice(0, 3);
    return `<div class="card"><div class="card-h"><h2>Defences and chains</h2></div><div class="card-b" style="display:grid;gap:10px">
      ${c ? `<div class="ctl-counts">${["bypassed", "absent", "weak", "tested", "correct", "not_testable"].filter((k) => c.counts?.[k]).map((k) => `<span>${stateChip(k)} <b>${c.counts[k]}</b></span>`).join("")}</div>
        <a href="#" data-goto="controls" class="small">Control effectiveness →</a>` : ""}
      ${ch ? (top.length ? top.map((x) => `<div class="small row" style="gap:8px">${S().sev(x.severity)}<span class="grow">${esc(x.title)}</span><span class="dim">${x.status === "confirmed" ? "evidenced" : "hypothesis"}</span></div>`).join("")
        + `<a href="#" data-goto="chains" class="small">${ch.length} attack chain${ch.length > 1 ? "s" : ""} →</a>` : '<div class="small dim">No attack chains.</div>') : ""}
    </div></div>`;
  }

  /** Finding drawer: how it was detected, how to reproduce, and which chains it belongs to. */
  function drawerSections(f, d) {
    const { esc } = S();
    const ev = f.evidence || {};
    const out = [];
    const v = VER[f.verification];
    if (v || ev.how_detected || f.confidence_score != null) {
      out.push(`<div class="sec"><h3>How Cataphract detected it</h3>
        <div class="row" style="gap:10px;flex-wrap:wrap">${v ? `<span class="tag" title="${esc(v[1])}">${esc(v[0])}</span>` : ""}
          ${f.confidence_score != null ? `<span class="small">Confidence <b>${esc(f.confidence_score)}</b>/100</span>` : ""}</div>
        ${ev.how_detected ? `<p class="small" style="margin:8px 0 0">${esc(ev.how_detected)}</p>` : ""}
        ${ev.reproduction_note ? `<p class="small" style="margin:8px 0 0;color:var(--warn)">${esc(ev.reproduction_note)}</p>` : ""}
        ${ev.timings ? `<p class="small mono" style="margin:8px 0 0">${Object.entries(ev.timings).map(([k, t]) => `${esc(k)} ${esc(t)}s`).join(" · ")}</p>` : ""}</div>`);
    }
    if ((f.repro || []).length) {
      out.push(`<div class="sec"><h3>Reproduce</h3><ol class="small repro">${f.repro.map((s) => {
        const m = s.match(/^Send the request: (curl .*)$/s);
        return m ? `<li>Send the request (session headers are placeholders):<div class="code"><button class="btn ghost cp" data-copy>Copy</button><pre>${esc(m[1])}</pre></div></li>` : `<li>${esc(s)}</li>`;
      }).join("")}</ol></div>`);
    }
    const chains = (d.extra?.chains || []).filter((c) => (c.findings || []).includes(f.fingerprint));
    if (chains.length) {
      out.push(`<div class="sec"><h3>Part of ${chains.length} attack chain${chains.length > 1 ? "s" : ""}</h3>${chains.map((c) =>
        `<div class="small row" style="gap:8px;margin-bottom:4px">${S().sev(c.severity)}<a href="#" data-goto="chains">${esc(c.title)}</a><span class="dim">${c.status === "confirmed" ? "evidenced" : "hypothesis"}</span></div>`).join("")}</div>`);
    }
    return out;
  }

  /** Small markers for the findings table. */
  function tableBadges(f) {
    const { esc } = S();
    const v = VER[f.verification];
    return `${f.confidence_score != null ? `<span class="small" title="${esc(v ? v[1] : "")}">${esc(f.confidence_score)}<span class="dim">/100</span></span>` : `<span class="small muted">${esc(f.confidence)}</span>`}
      ${(f.chains || []).length ? '<span class="tchip" title="Link in an attack chain">chain</span>' : ""}`;
  }

  window.CataphractAssurance = { renderControls, renderChains, renderSimulation, overviewCard, drawerSections, tableBadges, stateChip };
})();
