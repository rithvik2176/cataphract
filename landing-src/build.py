"""Builds the deployable landing/ folder from landing-src/index.template.html: inlines the seal (so its stroke can
animate) and the two waitlist forms. The template stays out of landing/ so only finished pages get deployed.
Run: python landing-src/build.py"""
from pathlib import Path

SRC = Path(__file__).parent
HERE = SRC.parent / "landing"


def form(where: str) -> str:
    return f'''<form name="waitlist" method="POST" data-netlify="true" netlify-honeypot="company" action="/thanks.html">
        <input type="hidden" name="form-name" value="waitlist"><input type="hidden" name="placement" value="{where}">
        <label class="hp">Leave this empty <input name="company" tabindex="-1" autocomplete="off"></label>
        <input type="email" name="email" required maxlength="254" placeholder="you@company.com" aria-label="Work email" autocomplete="email">
        <button class="btn" type="submit">Join the waitlist</button>
      </form>
      <div class="done" role="status">You're on the list. We'll email you when your early access is ready.</div>
      <div class="err" role="alert">That didn't go through. Please try again in a moment.</div>
      <div class="fine">One email when your spot opens. No spam, no sharing your address.</div>'''


seal = (HERE / "assets" / "seal.svg").read_text(encoding="utf-8")
seal = seal.replace("<svg ", '<svg class="seal" aria-label="Proven seal" ', 1)
html = (SRC / "index.template.html").read_text(encoding="utf-8")
html = html.replace("{{SEAL}}", seal).replace("{{FORM:hero}}", form("hero")).replace("{{FORM:footer}}", form("footer"))
(HERE / "index.html").write_text(html, encoding="utf-8")

(HERE / "thanks.html").write_text('''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>You're on the list · Cataphract</title><link rel="icon" href="assets/favicon.svg" type="image/svg+xml">
<style>@font-face{font-family:"Libre Franklin";font-weight:100 900;src:url("assets/fonts/libre-franklin-latin.woff2") format("woff2")}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#eef1ea;color:#13201c;font:17px/1.6 "Libre Franklin",system-ui,sans-serif;padding:24px}
main{max-width:520px;text-align:center}img{width:64px}h1{color:#0f3b33;font-size:34px;letter-spacing:-.02em;margin:18px 0 8px}a{color:#0f3b33;font-weight:650}</style></head>
<body><main><img src="assets/mark.svg" alt=""><h1>You're on the list.</h1><p>We'll email you once, when your early access to Cataphract is ready.</p><p><a href="/">Back to the page</a></p></main></body></html>
''', encoding="utf-8")
print("built index.html and thanks.html")
