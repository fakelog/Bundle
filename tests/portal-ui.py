"""Drive only the test file chooser on the private KDE accessibility bus."""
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


def dialog(title):
    desktop = Atspi.get_desktop(0)
    for _ in range(150):
        for app in children(desktop):
            if app.get_name() == 'xdg-desktop-portal-kde':
                for window in children(app):
                    if window.get_role_name() == 'dialog' and window.get_name() == title:
                        return window
        time.sleep(.1)
    raise SystemExit('KDE file chooser missing: ' + title)


window = dialog('Bundle os.medusa.Bundle.h' + sys.argv[1])
button = 'Cancel'
if len(sys.argv) == 3:
    field = next(obj for obj in descendants(window)
                 if obj.get_role_name() == 'combo box' and obj.get_name() == 'Name:')
    text = next(obj for obj in children(field) if 'EditableText' in obj.get_interfaces())
    assert text.set_text_contents(sys.argv[2])
    button = 'Open'
action = next(obj for obj in descendants(window)
              if obj.get_role_name() == 'button' and obj.get_name() == button)
assert action.do_action(0)
