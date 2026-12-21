"""Drive the embedded first-launch checklist in the private KWin session."""
import sys
import time
import gi
gi.require_version('Atspi', '2.0')
from gi.repository import Atspi


def children(obj):
    for i in range(obj.get_child_count()):
        yield obj.get_child_at_index(i)


def descendants(obj):
    for child in children(obj):
        yield child
        yield from descendants(child)


for _ in range(150):
    for app in children(Atspi.get_desktop(0)):
        if app.get_name().lower() != "kdialog":
            continue
        nodes = list(descendants(app))
        buttons = [x for x in nodes if x.get_role_name() == "button" and x.get_name() == sys.argv[1]]
        if not buttons:
            continue
        item, = [x for x in nodes if x.get_name().startswith("Wayland")]
        assert item.do_action(0)
        assert buttons[0].do_action(0)
        sys.exit(0)
    time.sleep(.1)
sys.exit("missing KDialog checklist")
