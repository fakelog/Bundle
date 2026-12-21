#!/usr/bin/env bash
# Disposable guest only. QEMU xHCI with usb-serial (0403:6001) and usb-tablet,
# virtio-serial-pci (1af4:1003) with one virtserialport, optional virtio GPUs.
set -euo pipefail
[[ $(id -u) != 0 ]]
cli=$PWD/target/${PROFILE:-debug}/bundle
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export XDG_STATE_HOME=$d/state
mkdir "$d/app"
cat >"$d/app/AppRun" <<'PY'
#!/usr/bin/python3
import errno, fcntl, os, socket, stat, sys, termios
from pathlib import Path

profile, *expected = sys.argv[1:]
nodes = {str(p) for glob in ('ttyUSB*', 'vport*', 'hidraw*', 'input/*', 'bus/usb/*/*', 'dri/*')
         for p in Path('/dev').glob(glob)}
assert nodes == set(expected), (nodes, expected)
for path in nodes:
    fd = os.open(path, os.O_RDWR | os.O_NONBLOCK | os.O_NOCTTY)
    assert stat.S_ISCHR(os.fstat(fd).st_mode)
    os.close(fd)

def check(fd, cmd, error):
    try:
        fcntl.ioctl(fd, cmd, 0)
    except OSError as e:
        assert e.errno == error, (profile, fd, hex(cmd), e.errno, error)
    else:
        raise AssertionError((fd, cmd))

# Unknown requests should reach the kernel only under the corresponding
# profile. Check both inherited stdout and a socket from an earlier grant.
assert stat.S_ISFIFO(os.fstat(1).st_mode)
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    for fd in (1, sock.fileno()):
        check(fd, termios.TIOCSTI, errno.EPERM)
        check(fd, 0x541c, errno.EPERM)  # TIOCLINUX
        check(fd, 0x64fe, errno.EPERM if profile == 'base' else errno.ENOTTY)
        check(fd, 0x46fe, errno.ENOTTY if profile == 'custom' else errno.EPERM)
print('device profile OK', profile, *sorted(nodes))
PY
chmod +x "$d/app/AppRun"
ports=(/dev/vport*p*)
[[ ${#ports[@]} == 1 && -c ${ports[0]} && -c /dev/ttyUSB0 ]]
usb=()
for dev in /sys/bus/usb/devices/*; do
    [[ -f $dev/idVendor && $(<"$dev/idVendor") == 0403 && $(<"$dev/idProduct") == 6001 ]] || continue
    printf -v node '/dev/bus/usb/%03d/%03d' "$(<"$dev/busnum")" "$(<"$dev/devnum")"
    usb+=("$node")
done
[[ ${#usb[@]} == 1 && -c ${usb[0]} ]]
usb+=(/dev/ttyUSB0)
cat >"$d/devices.toml" <<'TOML'
version = 1
id = "org.example.Devices"
entrypoint = "AppRun"
[permission.optional]
network = true
device.serial = {subsystem="usb", vendor="0403", product="6001"}
device.port = {subsystem="pci", vendor="1AF4", product="1003"}
device.controller = {subsystem="pci", vendor="1b36", product="000d"}
device.dri = true
TOML
file="$d/devices.bundle"
"$cli" pack "$d/app" --manifest "$d/devices.toml" -o "$file" >/dev/null
"$cli" check "$file"
"$cli" grant "$file" network
# Keep stdout a pipe even when invoked from a terminal.
probe() { "$cli" run "$file" "$@" | cat; }
probe base
"$cli" grant "$file" device=controller
probe base  # PCI xHCI must not expose USB children.
"$cli" grant "$file" device=serial
probe custom "${usb[@]}"
"$cli" grant "$file" device=port
probe custom "${ports[@]}" "${usb[@]}"
"$cli" revoke "$file" device=serial
probe custom "${ports[@]}"
"$cli" revoke "$file" device=port
probe base
"$cli" grant "$file" device=dri
if [[ ${GPU_TEST:-0} == 1 ]]; then
    render=(/dev/dri/renderD*)
    [[ ${#render[@]} -ge 2 ]]
    probe drm "${render[@]}"
    "$cli" grant "$file" device=serial
    probe custom "${render[@]}" "${usb[@]}"
    "$cli" revoke "$file" device=serial
    probe drm "${render[@]}"
else
    probe base
fi
"$cli" revoke "$file" device=dri
probe base
# Each mismatch changes just one ID, so both fields must be checked.
for key in serial port; do
    if [[ $key == serial ]]; then
        bus=usb vendor=0403 product=6001
    else
        bus=pci vendor=1af4 product=1003
    fi
    for mode in required optional; do
        bad_vendor=$vendor bad_product=$product
        if [[ $mode == required ]]; then bad_product=ffff; else bad_vendor=ffff; fi
        cat >"$d/missing.toml" <<TOML
version = 1
id = "org.example.Missing"
entrypoint = "AppRun"
permission.optional.network = true
permission.$mode.device.$key = {subsystem="$bus", vendor="$bad_vendor", product="$bad_product"}
TOML
        file="$d/$key-$mode.bundle"
        "$cli" pack "$d/app" --manifest "$d/missing.toml" -o "$file" >/dev/null
        "$cli" grant "$file" network
        "$cli" grant "$file" device="$key"
        if [[ $mode == required ]]; then
            if probe base >"$d/out" 2>&1; then exit 1; fi
            grep -F "required device unavailable: device=$key" "$d/out"
        else
            probe base
        fi
    done
done
echo 'USB/PCI selection and ioctl profiles OK'
