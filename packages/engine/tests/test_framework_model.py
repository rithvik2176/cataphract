"""The framework model (models/python.json) must reproduce the tables pyindex hard-coded before SI-S1 exactly, so moving
them to data changed no finding. A deliberate change to the model updates LEGACY here and the benchmark baseline."""
import re

from cataphract_engine import pyindex

LEGACY_SINKS = {
    "sqli": {"execute", "executemany", "executescript", "raw", "extra", "read_sql", "read_sql_query", "text", "mogrify"},
    "cmdi": {"os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output",
             "subprocess.check_call", "subprocess.getoutput", "subprocess.getstatusoutput", "commands.getoutput", "popen", "system"},
    "code": {"eval", "exec", "compile"},
    "path": {"open", "io.open", "send_file", "FileResponse", "os.remove", "os.unlink", "shutil.rmtree", "read_text", "read_bytes",
             "write_text", "write_bytes", "codecs.open", "aiofiles.open"},
    "redirect": {"RedirectResponse", "redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect"},
    "xss": {"HTMLResponse", "Markup", "make_response", "HttpResponse", "mark_safe"},
    "ssti": {"render_template_string", "Template", "from_string", "jinja2.Template"},
    "deser": {"pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "yaml.load", "yaml.unsafe_load", "jsonpickle.decode",
              "dill.loads", "shelve.open"},
    # model version 2 (SI-S2): server-side request forgery, used by dataflow v2
    "ssrf": {"requests.get", "requests.post", "requests.put", "requests.patch", "requests.delete", "requests.head", "requests.options",
             "httpx.get", "httpx.post", "httpx.put", "httpx.patch", "httpx.delete", "httpx.head", "httpx.stream",
             "urllib.request.urlopen", "urlopen", "urllib.request.Request", "urllib3.request"},
}
LEGACY_SANITIZERS = {
    "xss": {"escape", "html.escape", "markupsafe.escape", "bleach.clean", "cgi.escape", "quote", "quote_plus", "urlencode",
            "json.dumps", "tojson", "sanitize", "strip_tags"},
    "cmdi": {"shlex.quote", "quote", "pipes.quote"},
    "path": {"os.path.basename", "basename", "secure_filename", "werkzeug.utils.secure_filename"},
    "redirect": {"url_for", "reverse", "is_safe_url", "url_has_allowed_host_and_scheme"},
    "sqli": set(),
}


def test_model_reproduces_the_legacy_tables():
    assert pyindex.SINKS == LEGACY_SINKS
    assert pyindex.SANITIZERS == LEGACY_SANITIZERS
    assert list(pyindex.SANITIZERS) == list(LEGACY_SANITIZERS)          # first matching class wins, so order is behaviour
    assert pyindex.SANITIZERS_ALL == {"int", "float", "bool", "len", "UUID", "abs", "round", "hash", "id"}
    assert pyindex.REQ_SOURCES == {"args", "form", "values", "json", "files", "cookies", "headers", "GET", "POST", "COOKIES", "META",
                                   "query_params", "path_params", "data", "body", "params", "query"}
    assert pyindex.CLEAN_RESULT_CALLS == {"execute", "executemany", "fetchall", "fetchone", "fetchmany", "query", "first", "all",
                                          "commit", "connect", "cursor", "count", "exists"}
    assert pyindex.GUARD_RX.pattern == (r"(?:^|[._])(?:is_)?(?:safe|valid|allowed|permitted|trusted)\w*$|"
                                        r"url_has_allowed_host_and_scheme|is_safe_url")
    assert {k: v.pattern for k, v in pyindex.GUARD_CLASSES.items()} == {"redirect": "redirect|url|host|next", "path": "path|file|name"}
    assert pyindex.NON_SOURCE_ANN.pattern == r"\b(Request|Response|BackgroundTasks|Session|AsyncSession|WebSocket|HTTPConnection|Connection)\b"


def test_sink_names_are_unambiguous():
    seen = {}
    for cls, names in pyindex.SINKS.items():
        for n in names:
            assert n not in seen, f"{n} is a sink for both {seen[n]} and {cls}"
            seen[n] = cls
    assert pyindex.SINK_LOOKUP == seen


def test_model_patterns_compile_and_model_is_versioned():
    m = pyindex.load_model("python")
    assert m["language"] == "python" and isinstance(m["version"], int)
    re.compile(m["validator_guards"]["pattern"])
