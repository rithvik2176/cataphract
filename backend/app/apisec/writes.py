"""Write-based authorization tests (API1 and API5), run only with `allow_write_tests`.

Reading somebody else's record and changing it are different permissions, and APIs often check only the first. These
tests find out without changing anything on purpose:

* Ownership: user B writes back to A's record the value it already has. Only plain text fields are used (a title, a note),
  never ones that are hidden, look masked, or tend to set something off (status, e-mail, password). A PUT is sent only when
  every property it declares can be sent back as it was, so nothing is blanked. The record is read again afterwards.
* Administrative functions: an ordinary user sends a body that the specification says is incomplete, to a record that does
  not exist. A refusal (401/403) means authorization answered; a validation error means the request got past it. A server
  that ignores its own specification could still act on it, which is why this too needs the opt-in.

DELETE is never sent, and neither is a request without a body, since nothing about those can be made harmless.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional, Tuple

from ..checks.base import CONFIRMED, POTENTIAL, similarity
from .spec import Operation

REF = "https://owasp.org/API-Security/editions/2023/en/"
VERSION_KEY = re.compile(r"^_?(?:updated|modified|changed|last_?(?:updated|modified|changed)|version|revision|rev|etag|row_?version)(?:_?(?:at|on|time|date|by))?$", re.I)
# Text that describes a record. Writing it back unchanged does nothing but save the record again.
PLAIN_FIELD = re.compile(r"^(?:(?:display|full|first|last)_?name|name|title|label|description|summary|notes?|comments?|bio|about|subject|body|text|"
                         r"content|message|colou?r|city|company|nick_?name|tagline|caption|item)$", re.I)
MASKED = re.compile(r"\*{2,}|•{2,}|x{4,}|redacted|hidden|\[filtered\]|…$|\.\.\.$", re.I)
NOWHERE = 987654321


def properties(schema: Any) -> Tuple[Dict[str, Any], set]:
    """(properties, required names) of a body schema, with allOf parts combined."""
    if not isinstance(schema, dict):
        return {}, set()
    props, required = dict(schema.get("properties") or {}), set(schema.get("required") or [])
    for part in schema.get("allOf") or []:
        p, r = properties(part)
        props.update(p)
        required |= r
    return props, required


def _plain(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip()) and not MASKED.search(value)


def same_values_body(op: Operation, record: Dict, sensitive: re.Pattern) -> Optional[Dict]:
    """A body that leaves `record` as it is, or None when that can't be promised."""
    props, required = properties(op.body_schema)
    props = {k: v for k, v in props.items() if not (isinstance(v, dict) and v.get("readOnly"))}
    wanted = set(props) if op.method == "put" else required & set(props)
    field = next((k for k in sorted(props) if PLAIN_FIELD.match(k) and _plain(record.get(k))), None)
    if field is None or required - set(props):
        return None
    body = {}
    for k in wanted | {field}:
        v = record.get(k)
        if k not in record or v is None or sensitive.match(k) or (isinstance(v, str) and MASKED.search(v)):
            return None
        body[k] = v
    return body


async def ownership(t) -> None:
    """API1: does a write to another user's record go through?"""
    users = [i for i in t.ids if not i.is_admin]
    if len(users) < 2:
        return
    for op in t.spec.operations:
        if op.method not in ("patch", "put") or len(op.path_params) != 1 or not op.body_schema or "json" not in (op.body_type or ""):
            continue
        reader = next((o for o in t.spec.operations if o.method == "get" and o.path == op.path), None)
        if reader is None:
            op.results.setdefault("authz", {})["write test"] = "skipped: the record can't be read back"
            continue
        param = op.path_params[0].name
        pair = next(((a, b, sorted(foreign)[0]) for a in users for b in users if a is not b
                     for foreign in [t.owned_ids(a, reader, param) - t.owned_ids(b, reader, param)] if foreign), None)
        if pair:
            await _foreign_write(t, op, reader, param, *pair)


async def _foreign_write(t, op: Operation, reader: Operation, param: str, a, b, oid: str) -> None:
    from .engine import SENSITIVE_KEYS
    where = {param: oid}
    # Read twice: what changes between two reads (a counter, a clock) is no sign of a write.
    first, before = await t.call(reader, a, path_values=where), await t.call(reader, a, path_values=where)
    was0, was = (t.j(first) if t.ok(first) else None), (t.j(before) if t.ok(before) else None)
    if not isinstance(was, dict) or not isinstance(was0, dict):
        return
    seen = op.results.setdefault("authz", {})
    body = same_values_body(op, was, SENSITIVE_KEYS)
    if body is None:
        seen["write test"] = "skipped: no write is certain to leave the record as it is"
        return
    w = await t.call(op, b, path_values=where, body=body)
    seen[f"{b.name} writes {a.name}'s {oid}"] = w.status if w else None
    if not t.ok(w):
        return
    again = await t.call(reader, a, path_values=where)
    now = t.j(again) if t.ok(again) else None
    steady = {k for k in was if was0.get(k) == was[k]}
    moved = sorted(k for k in steady if isinstance(now, dict) and now.get(k) != was[k])
    stamped = [k for k in moved if VERSION_KEY.match(k)]
    other = [k for k in moved if k not in stamped]
    reply = t.j(w)
    returned = sorted(k for k in was if k not in body and k.lower() not in (param.lower(), "id") and was[k] not in (None, "", [], {}, True, False, 0)
                      and isinstance(reply, dict) and reply.get(k) == was[k])
    proof = []
    if stamped:
        proof.append(f"{a.name}'s record now shows a new {', '.join(stamped)}")
    if returned:
        proof.append(f"the reply to {b.name} contains {a.name}'s record, with fields {b.name} did not send ({', '.join(returned[:4])})")
    note = ""
    if other:
        back = {k: was[k] for k in other if k in properties(op.body_schema)[0]}
        r = await t.call(op, a, path_values=where, body={**body, **back}) if back else None
        note = (f" Although only existing values were sent, {', '.join(other)} changed; " + (
            f"Cataphract wrote the earlier values back as {a.name} (HTTP {r.status})." if r is not None else "restore this record by hand.")
            + " Check it.")
        t.ctx.log(f"Write test on {op.key()} {param}={oid} changed {', '.join(other)}", "warn")
    t.ctx.add(check_id="API1-BOLA-WRITE", owasp="API1", url=t.url_for(op, where).split("?")[0], parameter=param,
              status=CONFIRMED if proof or other else POTENTIAL, confidence="certain" if stamped or other else "firm" if returned else "tentative",
              vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
              title=f"Another user's object can be changed: {op.key()}",
              description=f"Identity '{b.name}' sent {op.method.upper()} for {param}={oid}, which belongs to '{a.name}', and got HTTP {w.status}. The body "
                          f"repeated the record's current {', '.join(sorted(body))}. "
                          + (f"Proof that it was accepted: {'; '.join(proof)}." if proof else "" if other else
                             "Nothing shows whether the write was saved: the server may accept such requests and ignore them. Check it by hand.") + note,
              impact="Any signed-in user can change other users' records by changing the identifier.",
              remediation="Load the object scoped to the caller before changing it (WHERE id = ? AND owner_id = current_user.id), in every "
                          "handler that writes, and not only in the one that reads.",
              cwe="CWE-639", references=[REF + "0xa1-broken-object-level-authorization/"],
              evidence={**w.evidence(), "payload": json.dumps(body)[:500]})


async def functions(t, admin_rx: re.Pattern) -> None:
    """API5: does an administrative write turn an ordinary user away before it looks at the request?"""
    user = next((i for i in t.ids if not i.is_admin), None)
    admin = next((i for i in t.ids if i.is_admin), None)
    if user is None:
        return
    for op in t.spec.operations:
        if op.method not in ("post", "put", "patch") or "json" not in (op.body_type or "") or not properties(op.body_schema)[1] \
                or not (admin_rx.search(op.path) or any(g.lower() in ("admin", "internal") for g in op.tags)):
            continue
        nowhere = {p.name: "00000000-0000-4000-8000-0000000000aa" if p.schema.get("format") == "uuid" else NOWHERE for p in op.path_params}
        u = await t.call(op, user, path_values=nowhere, body={})
        op.results.setdefault("authz", {})[f"{user.name} (non-admin), incomplete body"] = u.status if u else None
        if u is None or not (t.ok(u) or u.status in (400, 422)) or (t.ok(u) and t.soft404_like(u)):
            continue
        anon = await t.call(op, None, path_values=nowhere, body={})
        if anon is None or anon.status not in (401, 403):
            continue                       # everyone is answered this way: it says nothing about roles
        adm = await t.call(op, admin, path_values=nowhere, body={}) if admin else None
        same = adm is not None and adm.status == u.status and similarity(adm.text, u.text) > 0.9
        ran = t.ok(u)
        t.ctx.add(check_id="API5-BFLA-WRITE", owasp="API5", url=t.url_for(op, nowhere).split("?")[0], status=POTENTIAL,
                  confidence="firm" if same else "tentative", vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
                  title=f"Administrative write does not turn away an ordinary user: {op.key()}",
                  description=f"'{user.name}' (role {user.role}) sent a body without the required fields to an administrative operation and got HTTP "
                              f"{u.status}: " + ("the request was accepted." if ran else "the server checked the body instead of refusing the caller.")
                              + f" Without credentials it answers HTTP {anon.status}."
                              + (f" Administrator '{admin.name}' gets the same answer as '{user.name}'." if same else "")
                              + " A role check made after validation would also look like this, so confirm it in the handler or with a complete request "
                                "on a test record.",
                  impact="Ordinary users may be able to run administrative functions that change data.",
                  remediation="Check the role before anything else in the request is processed, for the whole administrative router (deny by default).",
                  cwe="CWE-285", references=[REF + "0xa5-broken-function-level-authorization/"], evidence={**u.evidence(), "payload": "{}"})
