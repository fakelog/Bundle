#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]]
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export HOME="$d" XDG_RUNTIME_DIR="$d/runtime" XDG_STATE_HOME="$d/state"
export XDG_CONFIG_HOME="$d/config" XDG_CACHE_HOME="$d/cache" XDG_DATA_HOME="$d/data"
unset PULSE_SERVER PULSE_COOKIE PULSE_RUNTIME_PATH PULSE_CLIENTCONFIG PIPEWIRE_REMOTE PIPEWIRE_RUNTIME_DIR PIPEWIRE_CONFIG_DIR PIPEWIRE_CONFIG_NAME
mkdir -m700 "$XDG_RUNTIME_DIR" "$d/app"
export bundle=$PWD/target/${PROFILE:-debug}/bundle file="$d/org.audio.bundle"
cat >"$d/app/AppRun" <<'APP'
#!/usr/bin/bash
set -euo pipefail
socket=$XDG_RUNTIME_DIR/pulse/native
[[ ! -e /dev/snd && ! -e $XDG_RUNTIME_DIR/pipewire-0 ]]
[[ ! -v BUNDLE_AUDIO_PLAYBACK && ! -v BUNDLE_AUDIO_RECORD && ! -v PULSE_COOKIE ]]
if [[ $1 == denied ]]; then
    [[ ! -e $socket && ! -v PULSE_SERVER ]]
    exit 0
fi
[[ -S $socket && $PULSE_SERVER == "unix:$socket" ]]
pactl info
# Send a non-silent signal through the virtual sink and read it back.
head -c 1920000 /dev/zero | tr '\000' '\025' >/tmp/signal
parec -d BundleSource --raw --rate=48000 --channels=2 --format=s16le >/tmp/input &
rec=$!
pacat --playback -d BundleSink --raw --rate=48000 --channels=2 --format=s16le </tmp/signal &
play=$!
trap 'kill "$rec" "$play" 2>/dev/null || true; wait || true' EXIT
for i in {1..100}; do
    sleep .1
    if [[ $(tr -d '\000' </tmp/input | wc -c) -gt 4096 ]]; then exit 0; fi
done
echo "No audio received" >&2
exit 1
APP
chmod +x "$d/app/AppRun"
"$bundle" pack "$d/app" -o "$file" audio >/dev/null
"$bundle" run "$file" denied
"$bundle" grant "$file" audio
"$file" denied 2>"$d/missing"
grep 'PulseAudio socket unavailable' "$d/missing"
timeout 90 dbus-run-session -- bash -se <<'SESSION'
set -uo pipefail
pipewire >"$HOME/pw.log" 2>&1 &
pw=$!
trap 'kill "${pulse:-}" "${loop:-}" "${wp:-}" "$pw" 2>/dev/null || true; wait || true' EXIT
for i in {1..100}; do [[ -S $XDG_RUNTIME_DIR/pipewire-0 ]] && break; sleep .05; done
wireplumber >"$HOME/wp.log" 2>&1 &
wp=$!
pipewire-pulse >"$HOME/pulse.log" 2>&1 &
pulse=$!
pw-loopback --capture-props='media.class=Audio/Sink node.name=BundleSink audio.position=[ FL FR ]' \
    --playback-props='media.class=Audio/Source node.name=BundleSource audio.position=[ FL FR ]' &
loop=$!
for i in {1..150}; do
    if pactl list short sources >"$HOME/sources" 2>"$HOME/pactl.log" && grep -q BundleSource "$HOME/sources"; then break; fi
    sleep .1
done
grep BundleSource "$HOME/sources" || { cat "$HOME"/*.log >&2; exit 1; }
"$bundle" run "$file" both
"$bundle" revoke "$file" audio
"$file" denied
echo "audio permissions OK"
SESSION
