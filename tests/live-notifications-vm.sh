#!/usr/bin/env bash
# Genuine managed Bundle -> private Notification -> canonical host XDG portal.
# Raw D-Bus ABI subset; operator separately observes the real desktop.
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")/.." && pwd)
skip() { echo "NOT_RUN: $*" >&2; exit 77; }
[[ ${BUNDLE_DISPOSABLE_VM:-0} == 1 && $(id -u) != 0 && -t 0 && -t 1 ]] || skip 'disposable graphical VM, ordinary interactive user'
[[ $# == 1 && $1 == /* ]] || { echo 'Usage: tests/live-notifications-vm.sh /absolute/path/to/bundle' >&2; exit 2; }
cli=$(realpath -- "$1")
[[ -x $cli && -x ${cli%/*}/bundle-runtime ]] || skip 'matched CLI/runtime'
account=$(getent passwd "$(id -u)" | cut -d: -f6)
[[ -n $account && $HOME == "$account" && $HOME == /* && $HOME != / && -d $HOME &&
   ${XDG_RUNTIME_DIR:-} == "/run/user/$(id -u)" && -S $XDG_RUNTIME_DIR/bus &&
   -n ${WAYLAND_DISPLAY:-} && -c /dev/fuse && -r /dev/fuse && -w /dev/fuse ]] || skip 'canonical graphical Wayland session and usable package FUSE required'
socket=$WAYLAND_DISPLAY
[[ $socket == /* ]] || socket="$XDG_RUNTIME_DIR/$socket"
[[ -S $socket ]] || skip 'Wayland socket unavailable'
bus_address="unix:path=$XDG_RUNTIME_DIR/bus"
if [[ -n ${DBUS_SESSION_BUS_ADDRESS:-} && $DBUS_SESSION_BUS_ADDRESS != "$bus_address" ]]; then
    [[ $DBUS_SESSION_BUS_ADDRESS == "$bus_address",guid=* &&
       ${DBUS_SESSION_BUS_ADDRESS##*,guid=} =~ ^[0-9a-f]{32}$ ]] || skip 'noncanonical session address'
fi
# The real host portal must resolve the packaged inert desktop identity.
# Unlike the file tests, do NOT relocate XDG_DATA_HOME.
[[ ${XDG_DATA_HOME:-$HOME/.local/share} == "$HOME/.local/share" &&
   ( -z ${XDG_DATA_DIRS:-} || $XDG_DATA_DIRS == /usr/share ||
     $XDG_DATA_DIRS == /usr/local/share:/usr/share ) ]] || skip 'default host XDG desktop lookup required'
desktop_id=io.github.fakelog.Bundle.Notifications
desktop_file="$desktop_id.desktop"
[[ -f /usr/share/applications/$desktop_file && ! -L /usr/share/applications/$desktop_file ]] &&
    cmp -s -- "$repo/packaging/bundle-portal/$desktop_file" "/usr/share/applications/$desktop_file" ||
    skip 'matching system-installed Bundle Notifications desktop identity required'
for dir in "$HOME/.local/share/applications" /usr/local/share/applications; do
    [[ ! -e $dir/$desktop_file && ! -L $dir/$desktop_file ]] || skip 'higher-priority notification desktop override'
done
for tool in dbus-monitor stdbuf timeout openssl; do
    command -v "$tool" >/dev/null || skip "$tool missing"
done
/usr/bin/python3 -I -c 'import dbus; print("dbus-python",dbus.version)' || skip 'missing dbus-python'
printf 'desktop=%q session=%q\n' "${XDG_CURRENT_DESKTOP:-unknown}" "${XDG_SESSION_TYPE:-unknown}"
"$cli" --version
sha256sum "$cli" "${cli%/*}/bundle-runtime"
if command -v pacman >/dev/null; then
    pacman -Q | grep -E '^xdg-desktop-portal([[:space:]]|-)' || true
elif command -v dpkg-query >/dev/null; then
    dpkg-query -W -f='${Package} ${Version}\n' 'xdg-desktop-portal*' || true
fi
echo 'Use an otherwise idle disposable desktop with Bundle Notifications permitted by the desktop itself.'
echo 'Keep the desktop environment notification tray/history observable. Do not dismiss or click the synthetic notifications, or change notification settings during the test.'
echo 'A banner that timed out by itself, or an unobservable history change, is not proof of withdrawal.'
read -r -t 180 -p 'Confirm these conditions (the test sends only synthetic notifications). Type DISPOSABLE: ' answer
[[ $answer == DISPOSABLE ]] || skip 'operator did not confirm'

work=$(mktemp -d "$HOME/BundleNotificationAcceptance.XXXXXXXX")
pid_a= pid_b= pid_c= monitor=
passed=false
finish() {
    for pid in "$pid_a" "$pid_b" "$pid_c"; do
        if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    done
    if [[ -n $monitor ]]; then kill -TERM "$monitor" 2>/dev/null || true; wait "$monitor" 2>/dev/null || true; fi
    if [[ $passed != true ]]; then
        echo 'NOT PASSED: notification display/withdrawal is not confirmed. No synthetic notification state should be relied on.' >&2
    fi
    echo "Guest evidence retained in $work; discard the disposable snapshot after inspection." >&2
}
trap finish EXIT
export XDG_STATE_HOME="$work/state" XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
mkdir -- "$work/AppDir" "$XDG_STATE_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
nonce=$(openssl rand -hex 8)
app="org.example.BundleN.F${nonce:0:8}"
install -m700 "$repo/tests/live-notifications-fixture.py" "$work/AppDir/AppRun"
cat >"$work/manifest.toml" <<TOML
version = 1
id = "$app"
entrypoint = "AppRun"
local_profile = "native-v1"
[permission.optional]
portal-notifications = true
TOML
openssl genpkey -algorithm ED25519 -out "$work/key.pem"
openssl pkey -in "$work/key.pem" -pubout -out "$work/public.pem"
"$cli" pack "$work/AppDir" --manifest "$work/manifest.toml" -o "$work/unsigned"
file="$work/fixture.bundle"
"$cli" sign "$work/unsigned" "$work/key.pem" -o "$file"
"$cli" trust "$app" "$work/public.pem"
"$cli" app install "$file"
"$cli" app shortcut "$app"
entry=$("$cli" app launcher-path "$app")
[[ -x $entry ]]
permission_state() {
    "$cli" permissions --json "$file" | /usr/bin/python3 -I -c '
import json,sys
r=json.load(sys.stdin)
assert r["id"]==sys.argv[1]
assert [(p["name"],p["required"],p["granted"]) for p in r["permissions"]]==[("portal-notifications",False,sys.argv[2]=="true")],r
print(r["sha256"])
' "$app" "$1"
}
digest=$(permission_state false)
[[ $digest =~ ^[0-9a-f]{64}$ ]]
control="$XDG_STATE_HOME/bundle/$digest/data"
echo "Expected source: Bundle Notifications; title prefix: Bundle [${digest:0:12}] $app:"
echo "Expected body prefix: Bundle test $nonce"
desktop=org.freedesktop.portal.Desktop
path=/org/freedesktop/portal/desktop
iface=org.freedesktop.portal.Notification
registry=org.freedesktop.host.portal.Registry
props=org.freedesktop.DBus.Properties
# A read-only calibration of the canonical host portal. GetNameOwner and
# Get(version) are bus queries, not notification additions/removals.
portal() {
    /usr/bin/python3 -I - "$bus_address" "${1:-}" <<'PY'
import dbus,sys
bus=dbus.bus.BusConnection(sys.argv[1])
name="org.freedesktop.portal.Desktop"
owner=bus.get_name_owner(name)
if sys.argv[2]:
    assert owner==sys.argv[2], "host portal epoch changed"
obj=bus.get_object(owner,"/org/freedesktop/portal/desktop",introspect=False)
v=obj.get_dbus_method("Get","org.freedesktop.DBus.Properties")(
    "org.freedesktop.portal.Notification","version",timeout=10)
assert isinstance(v,dbus.UInt32) and int(v)>=1
assert bus.get_name_owner(name)==owner
print(owner,int(v))
PY
}
read -r owner host_version <<<"$(portal)" || skip 'host Notification unavailable'
[[ $owner =~ ^:[0-9]+\.[0-9]+$ && $host_version =~ ^[0-9]+$ ]] || skip 'host Notification unavailable'
echo "host portal owner=$owner Notification version=$host_version"
# Record ONLY headers (no notification body, title or ID data; the
# selection is limited to our three portal method match rules). A stable unique destination and exact registry app_id
# are mandatory. No raw host daemon calls or synthetic host mutations.
monitor_log="$work/host-notification-headers.tsv"
stdbuf -oL -eL dbus-monitor --address "$bus_address" --profile \
    "type='method_call',path='$path',interface='$iface'" \
    "type='method_call',path='$path',interface='$registry',member='Register',arg0='$desktop_id'" \
    "type='method_call',destination='$owner',path='$path',interface='$props',member='Get',arg0='$iface'" \
    >"$monitor_log" 2>"$work/monitor.err" & monitor=$!
calibrated() {
    awk -F '\t' -v o="$owner" -v p="$props" '
        $1=="mc" && $5==o && $7==p && $8=="Get" {n++} END {print n+0}
    ' "$monitor_log"
}
for ((attempt=0;attempt<20;attempt++)); do
    [[ $(calibrated) == 0 ]] || break
    kill -0 "$monitor" 2>/dev/null || skip 'host header monitor exited'
    [[ $(portal "$owner") == "$owner $host_version" ]]
    sleep .1
done
[[ $(calibrated) -gt 0 && -s $monitor_log ]] || skip 'cannot calibrate read-only host header observer'
if grep -Eq 'Falling back to eavesdropping|Failed to setup match|unable to enable new-style monitoring' "$work/monitor.err"; then
    skip 'cannot establish genuine host bus monitor'
fi
barrier() {
    local before
    kill -0 "$monitor" 2>/dev/null
    # Observe a fresh, later Get after all synchronous client replies and
    # the relevant phase. This avoids treating a not-yet-read monitor log
    # as evidence of no host calls.
    before=$(calibrated)
    [[ $(portal "$owner") == "$owner $host_version" ]]
    for ((i=0;i<100;i++)); do
        [[ $(calibrated) -gt $before ]] && return 0
        kill -0 "$monitor" 2>/dev/null || return 1
        sleep .1
    done
    echo 'Host monitor synchronization failed.' >&2; return 1
}
host_calls() {
    awk -F '\t' -v o="$owner" -v n="$iface" -v r="$registry" '
        $1=="mc" && ($7==n || $7==r) {
            if ($5!=o || $4!~/^:[0-9]+\.[0-9]+$/ ||
                ($7==r && $8!="Register") ||
                ($7==n && $8!="AddNotification" && $8!="RemoveNotification")) {
                bad=1
            }
            print $8, $4
        }
        END {if (bad) exit 1}
    ' "$monitor_log"
}
expected=
check_host() {
    local actual
    barrier
    actual=$(host_calls)
    [[ $actual == "$expected" ]] || {
        printf 'Unexpected host call sequence. Expected:\n%s\nObserved:\n%s\n' "$expected" "$actual" >&2; return 1;
    }
}
append_host() {
    if [[ -n $expected ]]; then expected+=$'\n'; fi
    expected+="$1 $2"
}
new_sender() {
    local actual count sender
    barrier
    actual=$(host_calls)
    count=$(printf '%s\n' "$actual" | sed '/^$/d' | wc -l)
    [[ $count -ge 2 ]]
    sender=$(printf '%s\n' "$actual" | tail -n 1 | awk '$1=="AddNotification" {print $2}')
    [[ $sender =~ ^:[0-9]+\.[0-9]+$ ]]
    printf '%s\n' "$sender"
}
check_host
observe() {
    local message=$1 answer
    read -r -t 180 -p "Type OBSERVED only if you saw $message: " answer
    [[ $answer == OBSERVED ]] || { echo 'Operator observation absent or uncertain.' >&2; return 1; }
    printf 'OBSERVED %s\n' "$message" >>"$work/operator-observations.txt"
}
run_denied() {
    local phase=$1
    timeout --kill-after=10s 60 "$entry" "$phase" "$nonce" </dev/null >"$work/$phase.log" 2>&1 ||
        { cat "$work/$phase.log" >&2; return 1; }
    grep -Fx "completed $phase" "$work/$phase.log"
    check_host
}
wait_line() {
    local role=$1 line=$2 pid
    case "$role" in A) pid=$pid_a;; B) pid=$pid_b;; C) pid=$pid_c;; esac
    for ((i=0;i<700;i++)); do
        if grep -Fxq "$line" "$work/$role.log"; then return 0; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep .1
    done
    if grep -Fxq "$line" "$work/$role.log"; then return 0; fi
    cat "$work/$role.log" >&2
    echo "Missing $role progress: $line" >&2; return 1
}
advance() {
    [[ -d $control && ! -L $control ]]
    touch "$control/notification-$nonce-$1-$2"
    wait_line "$1" "$3"
}
run_denied ungranted
observe 'no synthetic notification before the separate grant'
"$cli" grant "$file" portal-notifications
[[ $(permission_state true) == "$digest" ]]
timeout --kill-after=20s 2100 "$entry" A "$nonce" </dev/null >"$work/A.log" 2>&1 & pid_a=$!
wait_line A ready
timeout --kill-after=20s 2100 "$entry" B "$nonce" </dev/null >"$work/B.log" 2>&1 & pid_b=$!
wait_line B ready
# Malformed and unowned operations in both live sandboxes also stay local.
check_host
advance A add added
sender_a=$(new_sender)
append_host Register "$sender_a"; append_host AddNotification "$sender_a"; check_host
observe 'A Original, with the stated source/build prefix and exact synthetic body'
advance B add added
sender_b=$(new_sender)
[[ $sender_b != "$sender_a" ]]
append_host Register "$sender_b"; append_host AddNotification "$sender_b"; check_host
observe 'two independent records A Original and B Original, both with the stated trusted prefix'
advance A foreign 'foreign denied'
check_host
advance A replace replaced
append_host AddNotification "$sender_a"; check_host
observe 'A Replaced instead of A Original (one A record), with B Original still independently present'
advance A remove removed
append_host RemoveNotification "$sender_a"; check_host
observe 'A withdrawn without withdrawing B Original'
advance A exit 'orderly exit'
wait "$pid_a"; pid_a=
check_host
# Refresh B to distinguish explicit broker withdrawal from an expired banner.
advance B replace replaced
append_host AddNotification "$sender_b"; check_host
observe 'B Cleanup visibly present before it exits'
advance B exit 'orderly exit'
wait "$pid_b"; pid_b=
append_host RemoveNotification "$sender_b"; check_host
observe 'B Cleanup withdrawn on orderly shutdown, not just a banner expiring'

# Independently exercise saved-scope withdrawal while the client is alive.
timeout --kill-after=20s 600 "$entry" C "$nonce" </dev/null >"$work/C.log" 2>&1 & pid_c=$!
wait_line C ready; check_host
advance C add added
sender_c=$(new_sender)
[[ $sender_c != "$sender_a" && $sender_c != "$sender_b" ]]
append_host Register "$sender_c"; append_host AddNotification "$sender_c"; check_host
observe 'C Original visibly present before revocation'
"$cli" revoke "$file" portal-notifications
[[ $(permission_state false) == "$digest" ]]
# The worker periodically rechecks the saved grant; allow it to reduce
# exact entries before testing any further client calls.
append_host RemoveNotification "$sender_c"
for ((i=0;i<150;i++)); do
    [[ $(host_calls) == "$expected" ]] && break
    kill -0 "$monitor" 2>/dev/null || exit 1
    sleep .1
done
check_host
observe 'C Original withdrawn while the client is still running'
advance C revoked 'live revoke denied'
check_host
advance C exit 'orderly exit'
wait "$pid_c"; pid_c=
check_host
run_denied revoked
observe 'no new synthetic notification after the revoked launch'
"$cli" app remove "$app"
passed=true
echo 'PASS: real managed raw-D-Bus Notification subset; host header evidence for exact operation sequence and separate observers for add/replace/withdraw, per-instance and per-sender denial, orderly shutdown and live revoke. No persistent notification, interactive action, toolkit-specific compatibility or crash-cleanup claim.'
