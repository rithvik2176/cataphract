"""Generates the public site pages (static HTML) with a shared header and footer. Run: python build.py
Every claim here must match an implemented capability; plan contents and prices come from /api/catalog at runtime."""
from pathlib import Path

HERE = Path(__file__).parent
NAV = [("/web-security", "Web"), ("/cloud-security", "Cloud"), ("/ai-security", "AI"), ("/features", "How it works"),
       ("/pricing", "Pricing"), ("/docs", "Docs")]


def page(slug, title, desc, body, scripts=False):
    nav = "".join(f'<a href="{h}"{" aria-current=page" if h == "/" + slug else ""}>{t}</a>' for h, t in NAV)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title><meta name="description" content="{desc}"><meta name="theme-color" content="#0f3b33">
<link rel="icon" href="/static/favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="/static/site/site.css?v=6">
</head><body>
<header class="top"><div class="wrap"><a class="brand" href="/home"><img src="/static/brand/mark.svg" alt="">CATAPHRACT</a>
<nav class="nav" aria-label="Main">{nav}</nav><a class="btn" href="/?login=1">Log in</a><a class="btn primary" href="/?signup=1">Start free</a></div></header>
<main>{body}</main>
<footer><div class="wrap"><div><a class="brand" href="/home" style="display:inline-flex"><img src="/static/brand/mark.svg" alt="">CATAPHRACT</a>
<p style="margin-top:10px;max-width:320px">Discover vulnerabilities. Understand attack paths. Fix security issues. Verify remediation. Stay protected.</p></div>
<div><h4>Product</h4><a href="/web-security">Web security</a><a href="/cloud-security">Cloud security</a><a href="/ai-security">AI security</a><a href="/pricing">Pricing</a></div>
<div><h4>Learn</h4><a href="/features">How it works</a><a href="/docs">Documentation</a><a href="/features#safety">Safety model</a></div>
<div><h4>Company</h4><a href="/about">About</a><a href="/contact">Contact</a><a href="/?login=1">Log in</a></div></div></footer>
{'<script src="/static/site/site.js?v=3"></script>' if scripts else ""}
</body></html>
"""


SEAL = '<img class="seal" src="/static/brand/seal.svg" alt="Proven">'
CERT = f"""<div class="cert"><div class="head"><span class="serial">F·4E21C9</span><span class="tag">Proven</span>{SEAL}</div>
<h2 class="h3" style="margin-bottom:16px">SQL injection reaches the customer database</h2>
<ol><li><b>Injection confirmed</b><small>Error-based SQL injection in <span class="mono">GET /product?id</span></small></li>
<li><b>Re-exploited in isolation</b><small>Database engine and table names read through the same parameter</small></li>
<li><b>Sensitive tables reachable</b><small><span class="mono">users</span>, <span class="mono">api_keys</span>: names and row counts only, never row values</small></li></ol>
<div class="foot"><b>Fix first:</b> parameterise the query in <span class="mono">app/routes/product.py:42</span>. Patch and regression test ready for review.</div></div>
<div class="example">Example of an attack-path report</div>"""

HOME = f"""
<section class="hero"><div class="wrap hero-grid"><div>
<div class="eyebrow">Web · Cloud · AI application security</div>
<h1 style="margin-top:14px">Proof, not<br>alert fatigue.</h1>
<p class="lede" style="margin-top:22px">Scanners list what might be wrong. Cataphract investigates how your systems could actually be compromised, re-exploits what it finds to prove it, opens the fix, and checks the fix on the live target.</p>
<div class="cta"><a class="btn primary lg" href="/?signup=1">Start free</a><a class="btn lg" href="/pricing">See plans</a></div>
<div class="note">Free plan, no card. Professional trial available.</div>
<div class="verbs"><span>Discover</span><span>Investigate</span><span>Validate</span><span>Correlate</span><span>Remediate</span><span>Verify</span><span>Monitor</span></div>
</div><div>{CERT}</div></div></section>
<div class="micro"></div>
<section><div class="wrap">
<div class="eyebrow">One engine, three divisions</div><h2 style="margin:10px 0 28px;max-width:760px">Your web apps, cloud accounts and AI features, assessed by the same engine and joined in one attack graph.</h2>
<div class="cols">
<div><h3>Web &amp; API security</h3><p>OWASP-based foundations, then the depth that matters: authenticated testing, cross-user API authorization, browser-executed XSS, business-logic workflows and attack-path validation.</p><a class="more" href="/web-security">Web security →</a></div>
<div><h3>Cloud security (AWS)</h3><p>Read-only by construction. Configuration checks, IAM privilege analysis and evidence-backed paths from the internet or any AWS account to your data.</p><a class="more" href="/cloud-security">Cloud security →</a></div>
<div><h3>AI security</h3><p>OWASP Top 10 for LLM applications: prompt injection (direct and through documents and URLs), system-prompt leakage, insecure output handling and excessive agency.</p><a class="more" href="/ai-security">AI security →</a></div>
</div></div></section>
<section style="padding-top:0"><div class="wrap">
<div class="eyebrow">Plans differ in depth, not just volume</div><h2 style="margin:10px 0 28px">Each tier unlocks different testing methods.</h2>
<div class="depth">
<div><div class="n">01 · FREE</div><h3>Discover</h3><p>Passive analysis: headers, TLS, exposed files, vulnerable libraries. Real findings, never hidden.</p></div>
<div><div class="n">02 · ESSENTIAL</div><h3>Assess</h3><p>Active injection and access-control tests, API checks, dependencies, scheduled scans.</p></div>
<div><div class="n">03 · PROFESSIONAL</div><h3>Investigate &amp; fix</h3><p>Authenticated and cross-user testing, autonomous agents, attack-path validation, verified fixes.</p></div>
<div><div class="n">04 · ENTERPRISE</div><h3>Operate</h3><p>High-impact validation, extended AI red teaming, autonomous remediation, SSO and the highest budgets.</p></div>
</div></div></section>
<section style="background:var(--sheet);border-top:1px solid var(--line);border-bottom:1px solid var(--line)"><div class="wrap split">
<div><div class="eyebrow">What “proven” means</div><h2 style="margin:10px 0 18px">A seal is earned, not printed.</h2>
<p class="lede">Every finding carries the evidence that produced it. The seal appears only when Cataphract confirmed the issue itself, and an attack path is marked proven only when each step was re-exploited. Signature matches from third-party tools and AI analysis are labelled as such and never treated as proof.</p></div>
<dl class="ledger">
<div><dt>Exploit proven</dt><dd>The payload's effect was observed: a reflected marker, a database error, a command result.</dd></div>
<div><dt>Response matched</dt><dd>The server's response demonstrated the weakness.</dd></div>
<div><dt>Advisory match</dt><dd>A dependency version is listed in a public advisory.</dd></div>
<div><dt>Suspected</dt><dd>Inferred from a version banner only. Never counted as a finding or in scores.</dd></div>
</dl></div></section>
<section class="band"><div class="wrap" style="display:flex;justify-content:space-between;align-items:center;gap:24px;flex-wrap:wrap">
<div><h2>See what an attacker could actually do.</h2><p class="lede" style="margin-top:12px">Start with the free plan on an application you own.</p></div>
<a class="btn lg" href="/?signup=1">Start free</a></div></section>"""


def division(slug, eyebrow, title, lede, points, division_key, extra=""):
    lis = "".join(f"<div><dt>{a}</dt><dd>{b}</dd></div>" for a, b in points)
    return f"""<section class="hero"><div class="wrap"><div class="eyebrow">{eyebrow}</div>
<h1 style="margin-top:14px;max-width:900px">{title}</h1><p class="lede" style="margin-top:22px">{lede}</p>
<div class="cta" style="display:flex;gap:12px;margin-top:28px"><a class="btn primary lg" href="/?signup=1">Start free</a><a class="btn lg" href="/pricing">Plans</a></div></div></section>
<div class="micro"></div>
<section><div class="wrap split"><div><h2>What it tests</h2><p class="lede" style="margin-top:14px">{extra}</p></div><dl class="ledger">{lis}</dl></div></section>
<section style="padding-top:0"><div class="wrap"><h2 style="margin-bottom:20px">By plan</h2><div data-division="{division_key}">Loading…</div></div></section>"""


WEB = division("web-security", "Web &amp; API security", "Find what's exploitable, prove it, fix it.",
               "Broad automated coverage across injection, access control, authentication, SSRF, cryptography, exposure and more, then depth: Professional and Enterprise test the way an attacker works, logged in, as different users, through a real browser, across multi-step workflows.",
               [("Injection", "SQL (error, boolean and time-based blind), NoSQL, OS command, template and XML (XXE) injection, header and host-header injection, reflected, stored and DOM XSS."),
                ("Access and auth", "IDOR, path traversal, open redirects, CSRF, SSRF to cloud metadata; session and cookie hardening, JWTs signed with guessable secrets."),
                ("Do your defences hold?", "Every defence gets a verdict: held under test, bypassed, weak, absent or not testable. Rate limits are attacked with spoofed client-IP headers, 401/403 pages with proxy and path tricks, input filters with parameter pollution, CSRF tokens by resubmitting without them."),
                ("JWT verification", "On authenticated scans your own session token is replayed with a corrupted signature, alg none, RS256→HS256 key confusion, kid injection and expired or foreign-issuer claims, to see what the server actually accepts."),
                ("Attack simulation", "A model of your application (routes, objects, roles, trust boundaries) from every scan, then on Professional, read-only probes as up to five test identities confirm IDOR, privilege escalation and unauthenticated access only when the responses prove access should have been refused. Reads only; roles are administrator or not. Rescans replay each confirmation to show it still present or fixed."),
                ("Attack chains", "Findings that are modest alone are joined into chains (XSS plus a readable session cookie, open redirect plus OAuth), each step marked evidenced or hypothesis. Chain membership raises priority."),
                ("Code security", "Free SAST and secret scanning on connected repositories, written for how security code goes wrong: decode-only JWTs, CORS that reflects any origin with credentials, auth middleware skipped by a URL substring, model output passed to eval. Data flow is traced in Python and JavaScript; other languages get the rules. Taint traces, git-history secrets and custom rules on Professional."),
                ("Exposure", "Misconfiguration, exposed files and consoles, secrets in pages and scripts, TLS, vulnerable components, GraphQL."),
                ("Email and domain", "SPF, DMARC, CAA and DNSSEC: whether attackers can send mail as your domain or get certificates for it."),
                ("Authenticated", "Crawl and test behind login with a test session you supply; sessions are encrypted at rest."),
                ("API", "OpenAPI import; cross-user authorization (BOLA/BFLA) with up to five identities, authentication, injection, SSRF and inventory; schema drift between scans."),
                ("Browser", "Headless Chromium proves XSS by execution and finds JavaScript-rendered routes; every off-origin request is blocked."),
                ("Business logic", "Your workflows replayed with steps skipped and prices or quantities tampered, after an admin approves."),
                ("Uploads", "Inert test files reveal executed uploads and stored-XSS vectors (opt-in, it writes files)."),
                ("Validation", "Proven findings re-exploited and chained into attack paths, with high-impact steps behind explicit approval."),
                ("Remediation", "A patch and a regression test that fails before and passes after, in an isolated worktree; then a retest on the live target. Publishing to GitHub and GitLab is in beta.")],
               "web", "Only domains and applications you are authorized to test. Active tests use non-destructive payloads; anything that writes data is opt-in.")
CLOUD = division("cloud-security", "Cloud security · AWS", "Read-only access. Real attack paths.",
                 "Connect an account with a CloudFormation role that uses AWS's own SecurityAudit and ViewOnlyAccess policies. Cataphract refuses every API call that is not a read, and never reads object contents or secret values.",
                 [("Configuration", "Root and user MFA, old keys, public S3, internet-open security groups, IMDSv1, public or unencrypted databases and volumes, CloudTrail, KMS rotation."),
                  ("IAM analysis", "Administrator principals, privilege-escalation primitives, roles anyone can assume, cross-account trust without an external ID."),
                  ("Attack paths", "Internet → exposed instance → instance role → data store, with the policy statement behind every step."),
                  ("Fixes", "Every finding includes a proposed CLI command or policy, collected into a review script. Nothing is applied for you."),
                  ("Monitoring", "Scheduled assessments with alerts on new findings to e-mail, Slack, Discord, Teams or a signed webhook.")],
                 "cloud", "Beta: tested against a simulated AWS, not yet a live account. Temporary credentials for each assessment, scoped by an external ID unique to your organization. Services the role cannot read are reported as unknown, never as secure.")
AI = division("ai-security", "AI application security", "Test the model the way users will abuse it.",
              "Register an LLM endpoint or AI feature and probe it for prompt injection, leakage, unsafe output and excessive agency, mapped to the OWASP Top 10 for LLM Applications. Canaries make leaks provable instead of guessed.",
              [("Prompt injection", "Direct injection and jailbreak attempts with canary tokens that prove when instructions were overridden."),
               ("Indirect injection", "Poisoned documents and canary web pages test retrieval (RAG) and URL-ingestion paths."),
               ("Leakage", "System-prompt leakage proven with your canary, plus sensitive and internal data disclosure."),
               ("Output handling", "Model output rendered as HTML or Markdown that executes script or exfiltrates data."),
               ("Agency", "High-impact tools exposed to the model and unauthorized tool use.")],
              "ai", "Probes never request harmful content or real actions. Probe budgets are set by plan and every probe is logged.")
FEATURES = f"""<section class="hero"><div class="wrap"><div class="eyebrow">How it works</div><h1 style="margin-top:14px;max-width:900px">Discover, investigate, validate, correlate, remediate, verify, monitor.</h1></div></section>
<div class="micro"></div>
<section><div class="wrap split"><div><h2>Autonomous assessments</h2><p class="lede" style="margin-top:14px">Nine specialised agents share one map of your application, so none repeats another's work. Every step is traced, budgets are hard limits, and anything that writes data or goes further than detection waits for an admin.</p></div>
<dl class="ledger"><div><dt>Reconnaissance</dt><dd>Scope, fingerprint, configuration, API specifications.</dd></div><div><dt>Mapping</dt><dd>Pages, forms, parameters and endpoints.</dd></div>
<div><dt>Authentication</dt><dd>Login, session and access control.</dd></div><div><dt>API testing</dt><dd>Cross-user authorization, auth and injection with your identities.</dd></div>
<div><dt>Injection</dt><dd>Every mapped parameter.</dd></div><div><dt>Business logic</dt><dd>Your workflows, approval-gated.</dd></div>
<div><dt>Validation</dt><dd>Re-exploitation into attack paths.</dd></div><div><dt>Analyst</dt><dd>Deduplication and evidence-ranked confidence.</dd></div>
<div><dt>Reporting</dt><dd>Including what was not tested, and why.</dd></div></dl></div></section>
<section style="padding-top:0"><div class="wrap split"><div><h2>One attack graph</h2><p class="lede" style="margin-top:14px">Web, API, cloud and AI results meet in one graph. Divisions are linked only on hard facts, such as a scanned site resolving to an EC2 instance's public IP, and inferred steps are labelled.</p></div>
<div><h2>Posture you can't game</h2><p class="lede" style="margin-top:14px">The posture score counts only the latest assessment of each asset, weighted by severity, exploitation evidence and business importance. Running more scans doesn't change it; fixing issues does.</p></div></div></section>
<section id="safety" style="background:var(--sheet);border-top:1px solid var(--line)"><div class="wrap"><h2 style="margin-bottom:22px">Safety model</h2>
<dl class="ledger"><div><dt>Authorization</dt><dd>Every target needs your attestation; attack-surface discovery needs proof of domain ownership.</dd></div>
<div><dt>Network guard</dt><dd>Private, link-local and cloud-metadata addresses are blocked for all scanner traffic, re-checked on every redirect.</dd></div>
<div><dt>Non-destructive</dt><dd>No DELETE requests, no data-modifying payloads; writes are opt-in and approval-gated.</dd></div>
<div><dt>Cloud</dt><dd>A code-level guard refuses every non-read AWS call and every read of secret material.</dd></div>
<div><dt>Remediation</dt><dd>Nothing is merged or deployed by Cataphract. Autonomous mode opens draft pull requests only when a regression test proves the fix.</dd></div>
<div><dt>Tenancy</dt><dd>Every record is scoped to your organization; secrets are encrypted at rest; all sensitive actions are audited.</dd></div></dl></div></section>"""
PRICING = """<section class="hero" style="padding-bottom:24px"><div class="wrap"><div class="eyebrow">Pricing</div><h1 style="margin-top:14px">Pay for depth.</h1>
<p class="lede" style="margin-top:18px">Free finds common issues. Essential assesses foundations. Professional investigates, validates and helps fix complex vulnerabilities. Enterprise runs security continuously across your stack.</p>
<p id="trial-terms" class="note" style="margin-top:14px;color:var(--muted)"></p></div></section>
<section style="padding-top:8px"><div class="wrap" id="pricing">Loading plans…</div></section>
<section style="padding-top:0"><div class="wrap split"><div><h2>Usage credits</h2><p class="lede" style="margin-top:14px">Each plan includes monthly credits. Expensive operations show their cost before they start, and nothing runs past your balance. Credits reset each month; packs top them up.</p></div><div id="credits"></div></div></section>
<section style="padding-top:0"><div class="wrap"><h2 style="margin-bottom:18px">Add-on services</h2><div id="addons"></div></div></section>
<section style="padding-top:0"><div class="wrap faq"><h2 style="margin-bottom:10px">Questions</h2>
<details><summary>What does the Free plan include?</summary><p>Passive scans of one site, about one Advanced (active) scan a month, weekly rescans, dependency, licence and infrastructure-as-code checks on one repository, container image scanning, a public trust page, two seats and 30 days of history. Every finding is shown in full; paid plans add testing methods, not visibility.</p></details>
<details><summary>What happens when a trial or subscription ends?</summary><p>The organization moves to Free. Assets, scans, reports and history are kept; only new advanced testing stops.</p></details>
<details><summary>Can Cataphract change my code or cloud?</summary><p>No change is applied without you. Cloud access is read-only by construction. Code fixes arrive as patches or draft pull requests; nothing is merged or deployed.</p></details>
<details><summary>What do “not available yet” items mean?</summary><p>They are planned and listed for transparency. They are never included in a plan until they work.</p></details>
<details><summary>How do I pay?</summary><p>Razorpay in India and Stripe internationally, where configured. Your plan changes only when the payment provider confirms the payment to us.</p></details>
</div></section>"""
ABOUT = """<section class="hero"><div class="wrap"><div class="eyebrow">About</div><h1 style="margin-top:14px;max-width:900px">Security testing should end in proof and a fix.</h1>
<p class="lede" style="margin-top:22px">Cataphract is built on one idea: a finding is only useful when you know it is real, how it combines with others, and how to close it. Every capability is held to that standard, and everything we don't do yet is listed as such.</p></div></section>"""
CONTACT = """<section class="hero"><div class="wrap split"><div><div class="eyebrow">Contact</div><h1 style="margin-top:14px">Talk to us</h1>
<p class="lede" style="margin-top:18px">Enterprise plans, custom limits, human-led assessments or questions about the product.</p></div>
<form class="form" id="contact-form"><label>Name<input name="name" required maxlength="120"></label><label>Work e-mail<input name="email" type="email" required maxlength="200"></label>
<label>Company<input name="company" maxlength="120"></label><label>Topic<select name="topic"><option>Enterprise plan</option><option>Human-verified assessment</option><option>Agency / white-label</option><option>Other</option></select></label>
<label>Message<textarea name="message" required maxlength="4000"></textarea></label><button class="btn primary lg" type="submit">Send</button>
<div class="msg" id="contact-msg" hidden></div></form></div></section>"""

PAGES = {
    "index": ("home", "Cataphract: proof-driven application security", "Web, cloud and AI security testing that proves what is exploitable, fixes it and verifies the fix.", HOME, False),
    "web-security": ("web-security", "Web & API security · Cataphract", "Authenticated, cross-user, browser-based and business-logic testing with validated attack paths.", WEB, True),
    "cloud-security": ("cloud-security", "Cloud security (AWS) · Cataphract", "Read-only AWS configuration, IAM and attack-path analysis.", CLOUD, True),
    "ai-security": ("ai-security", "AI application security · Cataphract", "Prompt injection, leakage, unsafe output and agency testing for LLM applications, with canary-proven results.", AI, True),
    "features": ("features", "How it works · Cataphract", "Autonomous agents, attack graph, posture score and the safety model.", FEATURES, False),
    "pricing": ("pricing", "Pricing · Cataphract", "Plans that differ in testing depth. Free, Essential, Professional and Enterprise.", PRICING, True),
    "about": ("about", "About · Cataphract", "Why Cataphract exists.", ABOUT, False),
    "contact": ("contact", "Contact · Cataphract", "Talk to the Cataphract team.", CONTACT, True),
}

# ---------------------------------------------------------------- documentation (rendered from docs/*.md)
DOCS_SRC = HERE.parent.parent / "docs"
DOC_GROUPS = [
    ("Start here", [("README.md", "", "Overview"), ("getting-started.md", "getting-started", "Getting started"),
                    ("concepts.md", "concepts", "Core concepts")]),
    ("Testing", [("web-and-api-security.md", "web-and-api-security", "Web and API security"),
                 ("code-security.md", "code-security", "Code security"),
                 ("ai-security.md", "ai-security", "AI application security"), ("cloud-security.md", "cloud-security", "Cloud security (AWS)"),
                 ("attack-simulation.md", "attack-simulation", "Attack simulation"),
                 ("autonomous-testing.md", "autonomous-testing", "Autonomous testing"),
                 ("attack-surface-and-monitoring.md", "attack-surface-and-monitoring", "Attack surface and monitoring")]),
    ("Acting on results", [("remediation.md", "remediation", "Remediation"),
                           ("intelligence-posture-compliance.md", "intelligence-posture-compliance", "Prioritization, posture, compliance"),
                           ("reports-and-agency.md", "reports-and-agency", "Reports, agencies, white-label"),
                           ("cli.md", "cli", "Developer CLI"),
                           ("security-intelligence.md", "security-intelligence", "Security intelligence"),
                           ("integrations.md", "integrations", "Integrations")]),
    ("Reference", [("reference/api.md", "api-reference", "API reference"), ("reference/plans.md", "plans", "Plans and credits"),
                   ("OPERATIONS.md", "operations", "Operations (self-hosting)")]),
]
DOC_SLUGS = {src: slug for _, items in DOC_GROUPS for src, slug, _ in items}


def doc_url(slug):
    return "/docs" + (f"/{slug}" if slug else "")


def render_doc(src):
    import html as _html
    import re
    import markdown  # build-time only: pip install markdown
    text = (DOCS_SRC / src).read_text(encoding="utf-8")
    md = markdown.Markdown(extensions=["tables", "fenced_code", "toc", "sane_lists"],
                           extension_configs={"toc": {"toc_depth": "2-3"}})
    body = md.convert(text)
    base = (DOCS_SRC / src).parent

    def link(m):  # repo-relative .md links become site URLs; anything unknown stays out of the published page
        target, anchor = m.group(1), m.group(2) or ""
        rel = (base / target).resolve().relative_to(DOCS_SRC.resolve()).as_posix()
        if rel not in DOC_SLUGS:
            raise SystemExit(f"{src}: links to {target}, which is not published")
        return f'href="{doc_url(DOC_SLUGS[rel])}{anchor}"'
    body = re.sub(r'href="([^"#:]+\.md)(#[^"]*)?"', link, body)
    body = re.sub(r'href="(#[^"]*)"', r'href="\1"', body)
    title = re.search(r"<h1[^>]*>(.*?)</h1>", body, re.S)
    title_text = re.sub("<[^>]+>", "", title.group(1)) if title else "Documentation"
    first_p = re.search(r"<p>(.*?)</p>", body, re.S)
    desc = _html.escape(re.sub("<[^>]+>", "", first_p.group(1)) if first_p else title_text, quote=True)[:180]
    toc = [(lvl, hid, re.sub("<[^>]+>", "", t)) for lvl, hid, t in re.findall(r'<h([23]) id="([^"]+)">(.*?)</h\1>', body)]
    return title_text, desc, body, toc


def doc_page(src, slug):
    title, desc, body, toc = render_doc(src)
    side = "".join(f'<div class="doc-group"><p class="doc-label">{g}</p>' + "".join(
        f'<a href="{doc_url(s_)}"{" aria-current=page" if s_ == slug else ""}>{t}</a>' for _, s_, t in items) + "</div>"
        for g, items in DOC_GROUPS)
    on_page = "".join(f'<a class="l{lvl}" href="#{hid}">{t}</a>' for lvl, hid, t in toc if lvl == "2")
    article = f"""<div class="wrap doc-layout"><nav class="doc-side" aria-label="Documentation">{side}</nav>
<article class="doc">{body}</article>{f'<aside class="doc-toc" aria-label="On this page"><p class="doc-label">On this page</p>{on_page}</aside>' if len(toc) > 2 else ""}</div>"""
    return page("docs", f"{title} · Cataphract docs", desc, article)


if __name__ == "__main__":
    for name, (slug, title, desc, body, scripts) in PAGES.items():
        (HERE / f"{name}.html").write_text(page(slug, title, desc, body, scripts), encoding="utf-8")
    (HERE / "docs").mkdir(exist_ok=True)
    n = 0
    for _, items in DOC_GROUPS:
        for src, slug, _ in items:
            out = HERE / "docs.html" if not slug else HERE / "docs" / f"{slug}.html"
            out.write_text(doc_page(src, slug), encoding="utf-8")
            n += 1
    print("built", len(PAGES), "pages and", n, "documentation pages")
