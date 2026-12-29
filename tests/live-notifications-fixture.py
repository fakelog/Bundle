#!/usr/bin/python3 -I
"""Synthetic text-only Notification client; standard D-Bus, no toolkit fallback."""

import os
from pathlib import Path
import re
import sys
import time
from xml.etree import ElementTree

import dbus

DESKTOP = "org.freedesktop.portal.Desktop"
OBJECT = "/org/freedesktop/portal/desktop"
NOTIFICATION = "org.freedesktop.portal.Notification"
PROPERTIES = "org.freedesktop.DBus.Properties"
NOT_ALLOWED = "org.freedesktop.portal.Error.NotAllowed"
INVALID = "org.freedesktop.DBus.Error.InvalidArgs"
ID = "shared"


def emit(msg):
    print(msg, flush=True)


def reject(name, operation, *args):
    try:
        operation(*args, timeout=20)
    except dbus.DBusException as exc:
        assert exc.get_dbus_name() == name, exc
    else:
        raise AssertionError("unexpected successful call: " + name)


def options(title, body):
    return dbus.Dictionary({"title": dbus.String(title), "body": dbus.String(body)}, signature="sv")


def text(nonce, role, phase):
    # Same private notification ID across all live processes; only these
    # synthetic labels distinguish their host-visible contents.
    return options(role + " " + phase, "Bundle test " + nonce + " " + role + " " + phase + ".")


def open_client():
    bus = dbus.SessionBus(private=True)
    assert not bus.name_has_owner("org.freedesktop.Notifications"), "raw host notifications bus visible"
    owner = str(bus.get_name_owner(DESKTOP))
    assert owner.startswith(":")
    obj = bus.get_object(owner, OBJECT, introspect=False)
    return bus, owner, obj


def introspect(obj, granted):
    xml = obj.get_dbus_method("Introspect", "org.freedesktop.DBus.Introspectable")(timeout=10)
    node = ElementTree.fromstring(str(xml))
    entries = node.findall(f"./interface[@name='{NOTIFICATION}']")
    assert bool(entries) == granted and len(entries) <= 1
    assert node.find("./interface[@name='org.freedesktop.host.portal.Registry']") is None
    if granted:
        [interface] = entries
        expected = {"AddNotification": [("s", "in"), ("a{sv}", "in")],
                    "RemoveNotification": [("s", "in")]}
        actual = {method.get("name"): [(arg.get("type"), arg.get("direction"))
                                      for arg in method.findall("arg")]
                  for method in interface.findall("method")}
        assert actual == expected
        assert not interface.findall("signal"), "unexpected action signal"
        [version] = interface.findall("property")
        assert version.attrib == {"name": "version", "type": "u", "access": "read"}


def denied(obj, nonce, role):
    introspect(obj, False)
    reject(NOT_ALLOWED, obj.get_dbus_method("Get", PROPERTIES), NOTIFICATION, "version")
    reject(NOT_ALLOWED, obj.get_dbus_method("GetAll", PROPERTIES), NOTIFICATION)
    reject(NOT_ALLOWED, obj.get_dbus_method("AddNotification", NOTIFICATION),
           ID, text(nonce, role, "Denied"))
    reject(NOT_ALLOWED, obj.get_dbus_method("RemoveNotification", NOTIFICATION), ID)


def granted_version(obj):
    introspect(obj, True)
    v = obj.get_dbus_method("Get", PROPERTIES)(NOTIFICATION, "version", timeout=10)
    assert isinstance(v, dbus.UInt32) and int(v) == 1, v
    p = obj.get_dbus_method("GetAll", PROPERTIES)(NOTIFICATION, timeout=10)
    assert set(p) == {"version"} and isinstance(p["version"], dbus.UInt32) and int(p["version"]) == 1


def main():
    mode, nonce = sys.argv[1:]
    assert re.fullmatch(r"[a-f0-9]{16}", nonce)
    assert mode in ("ungranted", "revoked", "A", "B", "C")
    runtime = Path(os.environ["XDG_RUNTIME_DIR"])
    assert os.environ["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=" + str(runtime / "bus")
    assert os.environ.get("GIO_USE_PORTALS") == "1"
    for mount in ("doc", "bundle-live-doc", "bundle-live-read", "bundle-live-write",
                  "bundle-folders", "bundle-workspace", "bundle-writable-documents"):
        assert not (runtime / mount).exists(), mount
    bus, owner, obj = open_client()
    try:
        if mode in ("ungranted", "revoked"):
            denied(obj, nonce, mode)
            emit("completed " + mode)
            return
        granted_version(obj)
        add = obj.get_dbus_method("AddNotification", NOTIFICATION)
        remove = obj.get_dbus_method("RemoveNotification", NOTIFICATION)
        reject(INVALID, add, "invalid/id", text(nonce, mode, "Invalid"))
        reject(INVALID, add, ID, options("<b>Invalid</b>", "No markup"))
        reject(INVALID, add, ID, dbus.Dictionary({"title": "Invalid", "default-action": "app.open"},
                                                 signature="sv"))
        reject(NOT_ALLOWED, remove, ID)
        control = Path(os.environ["XDG_DATA_HOME"])

        def wait_for(step):
            deadline = time.monotonic() + 1200
            marker = control / f"notification-{nonce}-{mode}-{step}"
            while not marker.is_file():
                if time.monotonic() >= deadline:
                    raise AssertionError("host did not authorize fixture step " + step)
                time.sleep(.1)
            assert str(bus.get_name_owner(DESKTOP)) == owner

        emit("ready")
        wait_for("add")
        assert add(ID, text(nonce, mode, "Original"), timeout=20) is None
        emit("added")
        if mode == "A":
            wait_for("foreign")
            peer, peer_owner, peer_obj = open_client()
            try:
                assert peer_owner == owner and peer.get_unique_name() != bus.get_unique_name()
                reject(NOT_ALLOWED, peer_obj.get_dbus_method("RemoveNotification", NOTIFICATION), ID)
            finally:
                peer.close()
            emit("foreign denied")
            wait_for("replace")
            assert add(ID, text(nonce, mode, "Replaced"), timeout=20) is None
            emit("replaced")
            wait_for("remove")
            assert remove(ID, timeout=20) is None
            reject(NOT_ALLOWED, remove, ID)
            emit("removed")
        elif mode == "B":
            wait_for("replace")
            assert add(ID, text(nonce, mode, "Cleanup"), timeout=20) is None
            emit("replaced")
        elif mode == "C":
            wait_for("revoked")
            denied(obj, nonce, mode)
            emit("live revoke denied")
        wait_for("exit")
        emit("orderly exit")
    finally:
        bus.close()


if __name__ == "__main__":
    main()
