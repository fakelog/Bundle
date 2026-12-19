#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]]
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
export XDG_STATE_HOME="$dir/state"
export BUNDLE_SECRET="not for app"
touch "$dir/secret"
mkdir "$dir/root"
cat > "$dir/root/AppRun" <<'PY'
#!/usr/bin/python3
import os,sys,errno,socket,pathlib
P=pathlib.Path
mode,secret,arg=sys.argv[1:]
assert arg=='foo $HOME; bar'
assert 'BUNDLE_SECRET' not in os.environ
assert not P(secret).exists()
for s in ['/dev/fuse','/driver','/filter','/run/dbus','/etc/shadow','/home/admin','/run/user/1000/bus']:
    assert not P(s).exists(),s
status=dict(l.split(':',1) for l in P('/proc/self/status').read_text().splitlines() if ':' in l)
assert int(status['CapEff'],16)==int(status['CapPrm'],16)==int(status['CapBnd'],16)==0 and os.getuid()!=0
assert int(status['NoNewPrivs'])==1 and int(status['Seccomp'])==2
assert not [x for x in P('/proc/self/fd').iterdir() if int(x.name)>2 and x.exists()]
# libffi can open a memfd during import. Check inheritance first.
import ctypes
lib=ctypes.CDLL(None,use_errno=True)
assert lib.syscall(272,0x10000000)==-1 and ctypes.get_errno()==errno.EPERM
assert lib.syscall(110)>=0
try:
    P('/app/extra').touch()
    raise AssertionError('writable image')
except OSError as e:
    assert e.errno==errno.EROFS
try:
    sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    assert mode=='allowed'
except OSError as e:
    assert mode!='allowed' and e.errno==errno.EPERM
for name in ['XDG_DATA_HOME','XDG_CONFIG_HOME','XDG_CACHE_HOME']:
    path=P(os.environ[name])/'test'
    if mode=='new':
        assert not path.exists()
        path.write_text('persistent')
    else:
        assert path.read_text()=='persistent'
print('sandbox OK',mode)
sys.exit(37)
PY
chmod +x "$dir/root/AppRun"
bundle=target/debug/bundle
file="$dir/demo pkg.bundle"
"$bundle" pack "$dir/root" org.demo AppRun "$file" network >/dev/null
expect37(){
    local rc=0
    "$@" "$dir/secret" 'foo $HOME; bar' || rc=$?
    [[ $rc == 37 ]] || { echo "expected 37, got $rc"; exit 1; }
}
expect37 "$bundle" run "$file" new
expect37 "$file" denied
"$bundle" grant "$file" network
"$bundle" permissions "$file" | grep -x 'network: true'
expect37 "$bundle" run "$file" allowed
echo other > "$dir/root/extra-content"
"$bundle" pack "$dir/root" org.demo AppRun "$dir/other.bundle" network >/dev/null
expect37 "$bundle" run "$dir/other.bundle" new
"$bundle" revoke "$file" network
"$bundle" permissions "$file" | grep -x 'network: false'
expect37 "$file" denied
if "$bundle" grant "$file" wayland; then exit 1; fi
echo "policy and isolation OK"
