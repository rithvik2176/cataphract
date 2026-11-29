from .a01_access_control import A01
from .a02_misconfig import A02
from .a03_supply_chain import A03
from .a04_crypto import A04
from .a05_injection import A05
from .a06_insecure_design import A06
from .a07_auth import A07
from .a08_integrity import A08
from .a09_logging import A09
from .a10_exceptions import A10

REGISTRY = {c.id: c for c in (A01(), A02(), A03(), A04(), A05(), A06(), A07(), A08(), A09(), A10())}


def catalog():
    return [{"id": c.id, "name": c.name, "title": c.title, "description": c.description,
             "tests": c.tests, "not_assessable": c.not_assessable} for c in REGISTRY.values()]
