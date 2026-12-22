"""Driver: the attacker controls the text of a Markdown document rendered with the include directive enabled."""
import mistune
from mistune.directives import Include, RSTDirective


def view(value):
    md = mistune.create_markdown(plugins=[RSTDirective([Include()])])
    state = md.block.state_cls()
    state.env["__file__"] = "/srv/docs/index.md"
    return md.parse(".. include:: " + value + "\n", state)
