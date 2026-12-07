"""Moved to the shared engine: cataphract_engine.signatures (packages/engine). This name is the same module object, so
existing imports and monkeypatches keep working."""
import sys

from cataphract_engine import signatures as _engine

sys.modules[__name__] = _engine
