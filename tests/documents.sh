#!/usr/bin/env bash
# Only invoked from gui.sh in the private VM session.
set -euo pipefail
[[ -S $XDG_RUNTIME_DIR/wayland-bundle && $XDG_RUNTIME_DIR == "$HOME/runtime" ]]
bundle=$1
check_grants(){
    python3 - "$1" "$2" <<'PYTHON'
import dbus, sys
bus = dbus.SessionBus()
docs = dbus.Interface(bus.get_object('org.freedesktop.portal.Documents',
                      '/org/freedesktop/portal/documents'), 'org.freedesktop.portal.Documents')
app = 'os.medusa.Bundle.h' + sys.argv[1]
grants = docs.List(app)
assert len(grants) == int(sys.argv[2])
for doc in grants:
    _, permissions = docs.Info(doc)
    assert list(permissions[app]) == ['read']
PYTHON
}
mkdir "$HOME/reader" "$HOME/first" "$HOME/second"
cat >"$HOME/reader/AppRun" <<'PY'
#!/usr/bin/python3
import os, sys
from pathlib import Path
if sys.argv[1:] == ['--bundle-revoke-documents']:
    print('forwarded')
    sys.exit(0)
if len(sys.argv) == 1:
    print('embedded launch', flush=True)
    sys.argv.append(Path('/app/build').read_text().strip())
root = Path(os.environ["XDG_RUNTIME_DIR"]) / "doc"
assert not Path('/.flatpak-info').exists()
assert 'DBUS_SESSION_BUS_ADDRESS' not in os.environ
if sys.argv[1] == 'denied':
    assert 'BUNDLE_DOCUMENTS' not in os.environ and not root.exists()
else:
    assert Path(os.environ['BUNDLE_DOCUMENTS']) == root
    assert not (root / 'by-app').exists()
    paths = list(root.glob('*/*'))
    assert len(paths) == 1, paths
    assert paths[0].read_text().strip() == sys.argv[1]
    try:
        paths[0].open('r+')
        raise AssertionError('writable document')
    except OSError:
        pass
print('documents OK', sys.argv[1], flush=True)
if len(sys.argv) == 3:
    import time
    for _ in range(200):
        try:
            paths[0].read_bytes()
        except OSError:
            print('live revocation OK', flush=True)
            break
        time.sleep(.05)
    else:
        raise SystemExit('document still readable after revoke')
PY
chmod +x "$HOME/reader/AppRun"
for name in first second; do
    echo "$name" >"$HOME/$name.txt"
    echo "$name" >"$HOME/reader/build"
    file="$HOME/$name/org.demo.Reader.bundle"
    "$bundle" pack "$HOME/reader" -o "$file" documents >/dev/null
    "$bundle" run "$file" denied
    digest=$("$bundle" permissions "$file" | awk 'NR == 1 {print $2}')
    if [[ $name == first ]]; then
        choose=("$bundle" grant "$file" documents)
    else
        choose=("$file" --bundle-choose-file)
    fi
    timeout 30 "${choose[@]}" >"$HOME/cancelled" &
    pid=$!
    python3 tests/portal-ui.py "$digest"
    if wait "$pid"; then exit 1; fi
    [[ ! -s $HOME/cancelled ]]
    check_grants "$digest" 0
    "$bundle" permissions "$file" | grep -x 'documents: false'
    "$file" denied
    timeout 30 "${choose[@]}" >"$HOME/selected" &
    pid=$!
    python3 tests/portal-ui.py "$digest" "$HOME/$name.txt"
    wait "$pid"
    if [[ $name == second ]]; then
        "$bundle" run "$file" --bundle-revoke-documents | grep -x forwarded
        grep -x 'documents OK second' "$HOME/selected"
    fi
    check_grants "$digest" 1
    "$file" "$name"
done
for name in first second; do
    file="$HOME/$name/org.demo.Reader.bundle"
    "$bundle" run "$file" "$name" watch >"$HOME/watch-$name" &
    pid=$!
    for i in {1..100}; do
        if grep -q 'documents OK' "$HOME/watch-$name"; then break; fi
        sleep .05
    done
    grep -x "documents OK $name" "$HOME/watch-$name"
    if [[ $name == second ]]; then
        "$file" --bundle-revoke-documents
    else
        "$bundle" revoke "$file" documents
    fi
    digest=$("$bundle" permissions "$file" | awk 'NR == 1 {print $2}')
    check_grants "$digest" 0
    wait "$pid"
    grep -x 'live revocation OK' "$HOME/watch-$name"
    "$file" denied
done
echo "KDE document isolation OK"
