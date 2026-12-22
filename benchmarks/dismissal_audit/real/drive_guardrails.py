"""Driver: the attacker controls a validator argument inside a RAIL spec."""
from guardrails.utils.validator_utils import parse_rail_arguments


def view(value):
    return parse_rail_arguments(["{" + value + "}"])
