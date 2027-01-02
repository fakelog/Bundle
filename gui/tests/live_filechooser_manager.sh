#!/bin/sh
set -eu
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export HOME="$tmp/home" XDG_CACHE_HOME="$tmp/cache" XDG_RUNTIME_DIR="$tmp/runtime"
mkdir -m 700 "$HOME" "$XDG_CACHE_HOME" "$XDG_RUNTIME_DIR"
cp -- "$1" "$tmp/manager-test"
cat > "$tmp/bundle" <<'PY'
#!/usr/bin/env python3
import json, os, sys
assert sys.argv[1:] == ["permissions", "--json", "/fixture/live.bundle"]
mode = os.environ["FIXTURE_MODE"]
row = dict(name="document-folders-write", granted=False, required=False)
report = dict(id="org.test.LiveChooser", sha256="a" * 64, desktop_name=None,
    publisher_sha256="b" * 64, allowed=True, installed=True,
    live_file_chooser="directory-write-v1", permissions=[row])
if mode == "unknown":
    report["live_file_chooser"] = "new-unrecognized-mode"
elif mode == "null":
    report["live_file_chooser"] = None
elif mode == "missing-scope":
    report["permissions"] = []
elif mode == "required":
    row["required"] = True
elif mode == "mixed":
    report["permissions"].append(dict(name="notifications", granted=False, required=False))
elif mode == "isolated-network":
    report["permissions"].append(dict(name="network", granted=False, required=True))
elif mode.startswith("shared-"):
    report["live_file_chooser"] = "directory-write-shared-network-v1"
    net = dict(name="network", granted=mode == "shared-granted", required=True,
               decision={"shared-granted":"granted", "shared-denied":"denied"}.get(mode,"pending"))
    report["permissions"].append(net)
    if mode == "shared-no-network":
        report["permissions"].remove(net)
    elif mode == "shared-optional":
        net["required"] = False
        del net["decision"]
    elif mode == "shared-legacy":
        del net["required"]
        del net["decision"]
    elif mode == "shared-folder-saved":
        row["granted"] = True
    elif mode == "shared-folder-missing":
        report["permissions"].remove(row)
    elif mode == "shared-native":
        report["local_profile"] = "native-v1"
    elif mode in ("shared-settings", "shared-uri", "shared-portal-notifications",
                  "shared-x11", "shared-notifications", "shared-other-doc"):
        name = {"shared-settings":"desktop-settings", "shared-uri":"open-uri-https",
                "shared-portal-notifications":"portal-notifications", "shared-x11":"x11",
                "shared-notifications":"notifications", "shared-other-doc":"documents"}[mode]
        report["permissions"].append(dict(name=name, granted=False, required=False))
    else:
        assert mode in ("shared-pending", "shared-granted", "shared-denied")
elif mode.startswith("files-"):
    report["live_file_chooser"] = "files-v1"
    report["permissions"] = []
    rows = [dict(name="documents", granted=False, required=False),
            dict(name="documents-write", granted=False, required=False)]
    if mode == "files-read":
        report["permissions"] = rows[:1]
    elif mode == "files-write":
        report["permissions"] = rows[1:]
    elif mode == "files-missing":
        pass
    else:
        report["permissions"] = rows
        if mode == "files-mixed":
            report["permissions"].append(row)
        elif mode == "files-required":
            rows[0]["required"] = True
        elif mode == "files-saved":
            rows[1]["granted"] = True
        elif mode == "files-legacy":
            del rows[0]["required"]
        elif mode == "files-uri-settings":
            report["permissions"].append(dict(name="open-uri-https", granted=False, required=False))
            report["permissions"].append(dict(name="desktop-settings", granted=False, required=False))
        elif mode == "files-wrong-profile":
            report["local_profile"] = "native-v1"
        elif mode == "files-network":
            report["permissions"].append(dict(name="network", granted=False, required=True))
        else:
            assert mode == "files-both"
elif mode.startswith("notify-"):
    del report["live_file_chooser"]
    report["local_profile"] = "native-v1"
    report["permissions"] = [dict(name="portal-notifications", granted=mode == "notify-on", required=mode == "notify-required")]
    if mode == "notify-legacy":
        report["permissions"].append(dict(name="notifications", granted=True, required=False))
    elif mode == "notify-profile":
        del report["local_profile"]
elif mode.startswith("uri-"):
    uri = dict(name="open-uri-https", granted=mode == "uri-on", required=mode == "uri-required")
    if mode != "uri-live":
        del report["live_file_chooser"]
        report["local_profile"] = "native-v1"
        report["permissions"] = []
    report["permissions"].append(uri)
    if mode == "uri-legacy":
        del report["local_profile"]
    elif mode == "uri-scope-legacy":
        del uri["required"]
    elif mode == "uri-network":
        report["permissions"].append(dict(name="network", granted=False, required=False))
    elif mode == "uri-off":
        report["permissions"].append(dict(name="desktop-settings", granted=False, required=False))
elif mode in ("settings-off", "settings-on", "settings-required", "settings-legacy"):
    settings = dict(name="desktop-settings", granted=mode == "settings-on", required=mode == "settings-required")
    if mode == "settings-legacy":
        del settings["required"]
    report["permissions"].append(settings)
else:
    assert mode == "valid"
print(json.dumps(report))
PY
chmod 700 "$tmp/bundle"
for mode in notify-off notify-on notify-required notify-profile notify-legacy valid settings-off settings-on unknown null missing-scope required mixed settings-required settings-legacy uri-off uri-on uri-live uri-required uri-legacy uri-scope-legacy uri-network files-read files-write files-both files-missing files-mixed files-required files-saved files-legacy files-uri-settings files-wrong-profile isolated-network files-network shared-pending shared-granted shared-denied shared-no-network shared-optional shared-legacy shared-folder-saved shared-folder-missing shared-native shared-settings shared-uri shared-portal-notifications shared-x11 shared-notifications shared-other-doc; do
    FIXTURE_MODE="$mode" QT_QPA_PLATFORM=offscreen "$tmp/manager-test"
done
