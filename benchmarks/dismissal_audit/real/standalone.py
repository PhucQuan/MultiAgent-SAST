"""Load one source file of a large project on its own. Its siblings and third-party imports become recording mocks, so
the file runs unmodified without building the whole project. Copied next to the driver in each tree."""
import importlib.abc
import importlib.machinery
import importlib.util
import sys
import types
from pathlib import Path
from unittest import mock

_STUB_PREFIXES: set[str] = set()


class _MockFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Any submodule under a declared package that was not copied into the tree becomes a recording mock, so one real
    source file runs without assembling the whole project."""

    def find_spec(self, name, path=None, target=None):
        if any(name == p or name.startswith(p + ".") for p in _STUB_PREFIXES):
            return importlib.machinery.ModuleSpec(name, self, is_package=True)
        return None

    def create_module(self, spec):
        mod = types.ModuleType(spec.name)
        mod.__path__ = []
        mod.__all__ = []        # a "from pkg import *" against a mock must import nothing, not iterate a mock
        mod.__getattr__ = lambda attr: mock.MagicMock(name=attr)
        return mod

    def exec_module(self, module):
        return None


_FINDER = _MockFinder()

ROOT = Path(__file__).resolve().parent



def load(rel: str, name: str | None = None, stub: list[str] | None = None):
    name = name or "standalone_" + Path(rel).stem
    if stub:                               # submodules of the project that were not copied become recording mocks
        _STUB_PREFIXES.update(stub)
        if _FINDER not in sys.meta_path:
            sys.meta_path.insert(0, _FINDER)
    if "." in name:                       # "pkg.mod": give relative imports a package to resolve in
        pkg = name.rsplit(".", 1)[0]
        if pkg not in sys.modules:
            holder = types.ModuleType(pkg)
            holder.__path__ = []
            holder.__getattr__ = lambda attr: mock.MagicMock(name=attr)
            sys.modules[pkg] = holder
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod
