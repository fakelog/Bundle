#!/usr/bin/python3 -I
"""Disposable VM's no-network HTTPS handler. Only a current fixture may log."""
import os
import pwd
import re
import sys

if len(sys.argv) != 2:
    sys.exit(1)
uri = sys.argv[1]
match = re.fullmatch(r"https://bundle-test\.invalid/([0-9a-f]{32})/(ungranted|revoked|async-decline|sync-allow|async-allow|qt-allow)", uri)
if not match:
    sys.exit(1)
# Fixed account HOME rather than an environment-supplied receipt path; never
# create a directory or write any caller-provided file. Refuse symlinks.
home = pwd.getpwuid(os.getuid()).pw_dir
folder = os.open(os.path.join(home, "BundleOpenURIAcceptance." + match[1]),
                 os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
fd = os.open("received", os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW, dir_fd=folder)
try:
    os.write(fd, (uri + "\n").encode("ascii"))
finally:
    os.close(fd)
    os.close(folder)
