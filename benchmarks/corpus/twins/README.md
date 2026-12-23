# Twin cases

Each case has a `vulnerable/` and a `fixed/` variant. Expected findings are marked in the
vulnerable variant with a `# SI-EXPECT <vclass>[|alt] reach=... exploit=... [span=N]` comment line directly
above the line an engine should report (a comment line, so it cannot change what a rule matches).
Fixed variants carry no markers: every finding there is a false positive.

| Case | What it measures |
|---|---|
| `sqli_direct` | Request parameter formatted into SQL in the handler. |
| `sqli_helper_module` | Request data passed to a helper in another module that builds SQL (inter-procedural, cross-file). |
| `cmdi_shell` | Shell command built from a request parameter. |
| `path_traversal` | File path from a request parameter. The fixed twin resolves the path and rejects anything outside the base directory with a guard statement that dominates the read (a guard-dominance trap). |
| `redirect_guard` | Open redirect. The fixed twin replaces an unsafe target with a constant in a branch (flow-sensitivity trap). |
| `redirect_partial_guard` | Open redirect where only one branch replaces the target: https://evil.example still passes. A tracer that drops taint on any reassignment misses it (flow-sensitivity trap, the counterpart of redirect_guard). |
| `xss_flask_return` | Reflected XSS through an HTML string returned by a Flask view. |
| `xss_fastapi_htmlresponse` | Reflected XSS through an HTMLResponse in FastAPI. |
| `ssti` | Server-side template injection. |
| `deserialization_pickle` | Untrusted pickle. |
| `yaml_load` | yaml.load with the full Loader. |
| `ssrf_indirect` | SSRF where the URL goes through a variable (the direct-call rule does not see it). |
| `jwt_no_verify` | JWT signature verification disabled. |
| `weak_password_hash` | Fast hash for passwords (the impact needs a database leak first). |
| `cors_credentials` | CORS with any origin and credentials. |
| `bola_flask` | Object loaded by a client-supplied id with no ownership check. |
| `missing_auth_sibling` | A route that skips the authentication its siblings use. |
| `admin_no_role` | An administrative route that checks sign-in but no role; `/admin` comes from `include_router` in another file, and the fixed twin checks the role in a dependency whose name does not say so. |
| `admin_no_role_express` | The same weakness in an Express handler. |
| `cors_reflected_origin` | The request's Origin copied into the response with credentials; the fixed twin compares it with a set. |
| `error_detail` | A stack trace held in a variable and returned; the fixed twin only logs it. |
| `jwt_none_by_hand` | Hand-written token verification that accepts the algorithm `none`. |
| `mass_assignment_loop` | A loop that copies every request field but the id onto the user. |
| `cookie_no_httponly` | A session cookie set without HttpOnly, next to a harmless one. |
| `role_check_skipped` | `if user and user.role != ...`: a request without a session skips the check. |
| `sqli_dead_code` | A real weakness in code nothing calls (reachability: unreachable). |
| `sqli_authenticated` | SQL injection behind a login (reachability: authenticated). |
| `sqli_test_only` | String-built SQL only in test code (reachability: test_only). |
| `sqli_int_cast` | The fixed twin formats an int() into SQL, which is safe; pattern rules cannot tell (sanitizer trap). |
| `sqli_method_view` | SQL injection in a class-based view registered with add_url_rule (entry-point discovery). |
| `sqli_second_order` | Second-order SQL injection: stored input read back from the database and formatted into SQL. |
| `llm_output_eval` | Model output executed with eval (prompt injection becomes code execution). |
| `hardcoded_signing_key` | A token signing key committed in source. |
