#!/usr/bin/env bash
# VM only. The test harness builds a native payload, then hides all tools
# except Bubblewrap and the FUSE driver for both launchers and check.
set -euo pipefail
[[ $(id -u) != 0 ]]
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
mkdir "$dir/app"
cli=$PWD/target/${PROFILE:-debug}/bundle
cc -x c -o "$dir/app/AppRun" - <<'C'
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2 || strcmp(argv[1], "a $HOME; *")) return 1;
    if (!getuid() || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 ||
        prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 2) return 2;
    if (socket(AF_INET, SOCK_STREAM, 0) >= 0 || errno != EPERM) return 3;
    const char *paths[] = {"/bin/sh", "/bin/bash", "/bin/grep", "/bin/setpriv",
                           "/bin/timeout", "/bin/head", "/bin/coreutils",
                           "/bundle-init", "/driver", "/dev/fuse", NULL};
    for (int i = 0; paths[i]; i++)
        if (access(paths[i], F_OK) == 0 || errno != ENOENT) return 4;
    puts("native payload OK without shell or coreutils");
    return 0;
}
C
"$cli" pack "$dir/app" -o "$dir/org.native.bundle"
root=(bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin
      --setenv XDG_STATE_HOME /state --dir /state --proc /proc --dev /dev
      --dev-bind /dev/fuse /dev/fuse --tmpfs /tmp --dir /usr/share
      --ro-bind /usr/lib /usr/lib --symlink usr/lib /lib --symlink usr/lib /lib64
      --symlink usr/bin /bin --ro-bind /usr/bin/bwrap /usr/bin/bwrap
      --ro-bind "$(command -v erofsfuse)" /usr/bin/erofsfuse
      --ro-bind "$cli" /bundle --ro-bind "$dir/org.native.bundle" /demo.bundle)
"${root[@]}" /bundle check /demo.bundle
pin=$("$cli" inspect "$dir/org.native.bundle" | sed -n 's/^sha256=//p')
"${root[@]}" /bundle --internal-pinned-v1 "$pin" /demo.bundle 'a $HOME; *'
"${root[@]}" /demo.bundle 'a $HOME; *'
# A distributor can provide a dedicated driver. Test priority and fail closed
# even if the fallback in PATH is valid.
dedicated=/usr/libexec/bundle/erofsfuse
"${root[@]}" --ro-bind "$(command -v erofsfuse)" "$dedicated" --setenv PATH /missing /bundle check /demo.bundle
touch "$dir/disabled"
if "${root[@]}" --ro-bind "$dir/disabled" "$dedicated" /bundle check /demo.bundle; then exit 1; fi
echo "dedicated driver selection OK"
