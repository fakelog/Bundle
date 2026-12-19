#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]]
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export HOME="$d" XDG_RUNTIME_DIR="$d/runtime" XDG_STATE_HOME="$d/state"
export XDG_CONFIG_HOME="$d/config" XDG_CACHE_HOME="$d/cache" XDG_DATA_HOME="$d/data"
unset PIPEWIRE_REMOTE PIPEWIRE_RUNTIME_DIR PIPEWIRE_CONFIG_DIR PIPEWIRE_CONFIG_NAME
mkdir -m700 "$XDG_RUNTIME_DIR" "$d/app"
export bundle=$PWD/target/${PROFILE:-debug}/bundle file="$d/org.audio.bundle"
cp tests/audio.py "$d/app/AppRun"
chmod +x "$d/app/AppRun"
"$bundle" pack "$d/app" -o "$d/org.player.bundle" playback >/dev/null
if "$bundle" grant "$d/org.player.bundle" record; then exit 1; fi
"$bundle" pack "$d/app" -o "$file" playback record >/dev/null
"$bundle" run "$file" denied
"$bundle" grant "$file" playback
if "$file" play >"$d/missing" 2>&1; then exit 1; fi
grep 'PipeWire socket unavailable' "$d/missing"
timeout 40 dbus-run-session -- bash -se <<'SESSION'
set -uo pipefail
pipewire >"$HOME/pw.log" 2>&1 &
pw=$!
trap 'kill "${loop:-}" "${wp:-}" "$pw" 2>/dev/null || true; wait || true' EXIT
for i in {1..100}; do [[ -S $XDG_RUNTIME_DIR/pipewire-0 ]] && break; sleep .05; done
wireplumber >"$HOME/wp.log" 2>&1 &
wp=$!
pw-loopback --capture-props='media.class=Audio/Sink node.name=BundleSink audio.position=[ FL FR ]' \
    --playback-props='media.class=Audio/Source node.name=BundleSource audio.position=[ FL FR ]' &
loop=$!
for i in {1..100}; do
    if pw-link -io >"$HOME/ports" && grep -q BundleSource:capture_FL "$HOME/ports" && grep -q BundleSink:playback_FL "$HOME/ports"; then break; fi
    sleep .05
done
grep Bundle "$HOME/ports"
"$bundle" run "$file" play
"$bundle" grant "$file" record
"$file" both
"$bundle" revoke "$file" playback
"$bundle" run "$file" capture
# A capture stream must not survive disconnect or abrupt launcher death.
for mode in disconnect hold; do
    "$bundle" run "$file" "$mode" >"$HOME/$mode" &
    owner=$!
    for i in {1..150}; do
        if grep -q ready "$HOME/$mode"; then break; fi
        sleep .05
    done
    grep -q ready "$HOME/$mode"
    if [[ $mode == disconnect ]]; then
        for i in {1..100}; do
            if ! pgrep -P "$owner" -x pw-cat; then break; fi
            sleep .05
        done
        if pgrep -P "$owner" -x pw-cat; then exit 1; fi
        kill -TERM "$owner"
        wait "$owner" || true
    else
        recorder=$(pgrep -P "$owner" -x pw-cat)
        kill -KILL "$owner"
        wait "$owner" || true
        for i in {1..100}; do
            state=$(ps -o stat= -p "$recorder" || true)
            if [[ -z $state || $state == Z* ]]; then break; fi
            sleep .05
        done
        [[ -z $state || $state == Z* ]]
    fi
    echo "capture stopped ($mode)"
done
"$bundle" revoke "$file" record
"$file" denied
echo "audio permissions OK"
SESSION
