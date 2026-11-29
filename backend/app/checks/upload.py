"""Insecure file upload testing (CWE-434), opt-in: it writes files to the target.

Runs only when the scan has `submit_forms` enabled (Advanced profile and above with the write opt-in). For each upload
form it submits three *inert* files with a unique marker, then looks for where the server serves them:

  * ctph-<id>.html  (text/html)   served inline from the site's origin       → stored XSS vector (confirmed)
  * ctph-<id>.svg   (image/svg+xml) served inline as SVG                       → stored XSS vector (confirmed)
  * ctph-<id>.php   declared as image/png, body "<?php /* … */ ?>MARKER"     → if fetched back *without* the PHP tag but
                    with the marker, the server executed it                    → remote code execution (confirmed)

No file contains script or executable instructions: the PHP file is an empty comment block, the HTML/SVG only a marker
element. Files cannot be deleted afterwards, so every finding names the files left behind for the customer to remove.
"""
from __future__ import annotations

import re
import secrets
from typing import Dict, List, Tuple
from urllib.parse import urljoin, urlsplit

from .base import CONFIRMED, POTENTIAL, default_value

OW = "A06"
REF = ["https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload",
       "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html"]
GUESS_DIRS = ("/uploads/", "/upload/", "/files/", "/media/", "/static/uploads/", "/images/", "/user-content/")
MAX_FORMS = 3


def multipart(fields: Dict[str, str], file_field: str, filename: str, ctype: str, data: bytes) -> Tuple[bytes, str]:
    boundary = "ctph" + secrets.token_hex(12)
    out = b""
    for k, v in fields.items():
        out += (f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n').encode() + str(v).encode() + b"\r\n"
    out += (f'--{boundary}\r\nContent-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'
            f"Content-Type: {ctype}\r\n\r\n").encode() + data + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return out, f"multipart/form-data; boundary={boundary}"


def payloads(tok: str) -> List[Dict]:
    marker = f"ctph-upload-{tok}"
    return [
        {"kind": "html", "name": f"ctph-{tok}.html", "ctype": "text/html", "marker": marker,
         "data": f'<!doctype html><html><body><p id="{marker}">Cataphract upload test file. Safe to delete.</p></body></html>'.encode()},
        {"kind": "svg", "name": f"ctph-{tok}.svg", "ctype": "image/svg+xml", "marker": marker,
         "data": f'<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><text id="{marker}">t</text></svg>'.encode()},
        {"kind": "php", "name": f"ctph-{tok}.php", "ctype": "image/png", "marker": marker,
         "data": f"<?php /* cataphract upload test, safe to delete */ ?>{marker}".encode()},
    ]


class UploadTester:
    def __init__(self, ctx):
        self.ctx = ctx

    def forms(self) -> List:
        return [f for f in self.ctx.site.forms if f.method == "POST" and any(i.get("type") == "file" for i in f.inputs)][:MAX_FORMS]

    async def run(self):
        for form in self.forms():
            await self.test_form(form)

    async def test_form(self, form):
        ctx = self.ctx
        file_field = next(i["name"] for i in form.inputs if i.get("type") == "file" and i.get("name"))
        fields = {i["name"]: default_value(i) for i in form.inputs if i.get("name") and i.get("type") not in ("file", "submit", "button", "image", "reset")}
        tok = secrets.token_hex(4)
        left: List[str] = []
        for p in payloads(tok):
            body, ctype = multipart(fields, file_field, p["name"], p["ctype"], p["data"])
            r = await ctx.req("POST", form.action, content=body, headers={"Content-Type": ctype})
            if r is None or r.status >= 400:
                continue
            left.append(p["name"])
            fetched = await self.locate(r, p["name"])
            if fetched:
                self.judge(form, p, fetched, left, file_field)

    async def locate(self, resp, name: str):
        """Find where the uploaded file is served: links in the upload response first, then common directories."""
        ctx = self.ctx
        cands: List[str] = []
        for m in re.finditer(r"""(?:href|src)=["']([^"']*%s[^"']*)["']""" % re.escape(name), resp.text or "", re.I):
            cands.append(urljoin(resp.url, m.group(1)))
        cands += [ctx.url(d + name) for d in GUESS_DIRS]
        seen = set()
        origin = urlsplit(ctx.target_url).netloc
        for u in cands:
            if u in seen or urlsplit(u).netloc != origin:
                continue  # only fetch back from the scanned origin
            seen.add(u)
            g = await ctx.get(u, follow_redirects=False, max_body=200_000)
            if g is not None and g.status == 200:
                return g
        return None

    def judge(self, form, p: Dict, g, left: List[str], field: str):
        ctx = self.ctx
        body = g.text or ""
        ctype = (g.headers.get("content-type") or "").split(";")[0].strip().lower()
        disp = (g.headers.get("content-disposition") or "").lower()
        inline = "attachment" not in disp
        cleanup = f"Test files left on the server (remove them): {', '.join(left)}."
        ev = {"upload_form": form.page_url, "upload_action": form.action, "uploaded_as": p["name"], "declared_type": p["ctype"],
              "served_at": g.url, "served_content_type": ctype or None, "content_disposition": disp or None,
              "body_excerpt": body[:300], "files_left": list(left)}
        if p["kind"] == "php" and p["marker"] in body:
            if "<?php" not in body:
                ctx.add(check_id="A06-UPLOAD-RCE", owasp=OW, url=g.url, parameter=field, status=CONFIRMED, confidence="certain",
                        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", title="Uploaded server-side script is executed",
                        description=f"A .php file uploaded through {form.page_url} (declared as {p['ctype']}) was served from {g.url} with its "
                                    "PHP block interpreted: the response contains the marker but not the PHP tag. " + cleanup,
                        impact="Anyone who can upload a file can run arbitrary code on the server.",
                        remediation="Allow-list extensions and verify content by magic bytes; rename uploads to random names without the "
                                    "original extension; store them outside the web root or on object storage; never route uploads to an "
                                    "interpreter.", cwe="CWE-434", references=REF, evidence=ev)
            else:
                ctx.add(check_id="A06-UPLOAD-DANGEROUS-EXT", owasp=OW, url=g.url, status=POTENTIAL, confidence="firm", severity="medium",
                        title="Server-side script extension accepted and served from the web root",
                        description=f"A .php file declared as {p['ctype']} was accepted and is served back from {g.url}. It was not executed "
                                    "here, but a different extension or server configuration change could make it executable. " + cleanup,
                        remediation="Reject executable extensions and rename uploads to random names.", cwe="CWE-434", references=REF, evidence=ev)
        elif p["kind"] in ("html", "svg") and p["marker"] in body and inline and ctype in ("text/html", "image/svg+xml", "application/xhtml+xml"):
            ctx.add(check_id="A06-UPLOAD-STORED-XSS", owasp=OW, url=g.url, parameter=field, status=CONFIRMED, confidence="certain",
                    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    title=f"Uploaded {p['kind'].upper()} is served inline from the site's origin",
                    description=f"An {p['kind'].upper()} file uploaded through {form.page_url} is served from {g.url} as {ctype} without "
                                "Content-Disposition: attachment. Any script inside such a file runs in the site's origin for every visitor "
                                "who opens the link (stored XSS). The test file contained no script. " + cleanup,
                    impact="Session theft and actions as any user who opens a link to the uploaded file.",
                    remediation="Serve user uploads from a separate cookieless domain, with Content-Disposition: attachment and "
                                "X-Content-Type-Options: nosniff; allow-list image types and verify them by content.",
                    cwe="CWE-434", references=REF, evidence=ev)
