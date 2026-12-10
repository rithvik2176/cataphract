"""Organization model extensions: sanitizers an operator accepted (design section 3.2 C10, task 1).

An AI adjudication ("is clean_input() a sanitizer for sqli?") is only a proposal. When an operator accepts it, the
server passes the accepted entries to the next analysis, and the tracers (pyindex, flow.taint, jsindex) treat those
functions as sanitizers for that class *after* the shipped model, exactly as if they were in models/<language>.json.

The entries live in a context variable for the duration of one analysis: concurrent analyses of different
organizations in one process (threads or asyncio tasks) never see each other's entries.

    with model_ext.use({"python": {"sqli": ["clean_input"]}}):
        hits = PyIndex(texts).trace_all()
"""
from __future__ import annotations

import contextvars
import re
from contextlib import contextmanager
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

LANGUAGES = ("python", "javascript")
NAME = re.compile(r"^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*){0,4}$")
_EXTRA: contextvars.ContextVar[Optional[Dict[str, Dict[str, Set[str]]]]] = contextvars.ContextVar("cataphract_model_ext", default=None)


def valid_name(name: str) -> bool:
    return bool(name) and len(name) <= 120 and bool(NAME.match(name))


def normalize(ext: Optional[Dict]) -> Dict[str, Dict[str, Set[str]]]:
    """{language: {class: [function, ...]}} with unknown languages and malformed names dropped."""
    out: Dict[str, Dict[str, Set[str]]] = {}
    for lang, classes in (ext or {}).items():
        if lang not in LANGUAGES or not isinstance(classes, dict):
            continue
        for cls, names in classes.items():
            keep = {n for n in (names or []) if isinstance(n, str) and valid_name(n)}
            if keep and isinstance(cls, str) and cls:
                out.setdefault(lang, {}).setdefault(cls, set()).update(keep)
    return out


@contextmanager
def use(ext: Optional[Dict]) -> Iterator[None]:
    token = _EXTRA.set(normalize(ext) or None)
    try:
        yield
    finally:
        _EXTRA.reset(token)


def sanitizer_items(base: Dict[str, Set[str]], language: str) -> Iterable[Tuple[str, Set[str]]]:
    """The model's (class, names) pairs, then the accepted extensions for this language: the shipped model wins ties."""
    extra = (_EXTRA.get() or {}).get(language)
    if not extra:
        return base.items()
    return list(base.items()) + [(c, n) for c, n in extra.items()]


def active() -> List[Dict]:
    """The extensions in force, as {language, class, function} rows (for provenance in results)."""
    return [{"language": lang, "class": c, "function": f}
            for lang, classes in sorted((_EXTRA.get() or {}).items()) for c, names in sorted(classes.items()) for f in sorted(names)]
