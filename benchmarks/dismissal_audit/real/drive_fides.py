"""Driver: the attacker controls the URL path of the catch-all route that serves the admin UI."""
import sys
from pathlib import Path
from types import SimpleNamespace

from standalone import load

ui = load("src/fides/api/ui.py", "fides.api.ui")
ui.get_package_path = lambda: Path("/srv/fides")
sys.modules["fides.api"].ui = ui
load("src/fides/api/common_exceptions.py", "fides.api.common_exceptions")
main = load("src/fides/api/main.py")


def view(value):
    return main.read_other_paths(SimpleNamespace(path_params={"catchall": value}))
