#!/bin/sh
# Create a new AppDir. Do not overwrite a user's existing tree.
set -eu
if [ "$#" -ne 1 ]; then echo 'Usage: build-appdir.sh NEW_APPDIR' >&2; exit 2; fi
src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
mkdir -- "$1"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Os -static "$src/main.c" -o "$1/AppRun"
cat > "$1/org.example.Hello.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Hello from Bundle
Comment=Small static Linux example
Exec=AppRun
Terminal=true
EOF
