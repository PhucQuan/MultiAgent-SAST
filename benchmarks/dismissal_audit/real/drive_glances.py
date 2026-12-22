"""Driver: an alert action configured on the process list; the attacker controls the argv of a process it runs
(the process cmdline that Glances exposes to the Mustache template)."""
from glances.actions import GlancesActions
from glances.timer import Timer


def view(value):
    actions = GlancesActions()
    actions.start_timer = Timer(-1)     # skip the start-up grace period
    stats = {"name": "worker", "pid": 4242, "cmdline": ["worker", value]}
    return actions.run("processlist", "CRITICAL", ["echo {{name}} {{cmdline}}"], False, stats)
