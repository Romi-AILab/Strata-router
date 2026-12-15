#!/bin/sh
# Strata one-key entry for POSIX (macOS/Linux) -- same contract as !-start.bat:
# run it from inside your clone and the same window does setup (if blank)
# then router + live panel.  This file must stay LF-only (the shebang is a
# shell's byte-level contract -- same law as update.sh, pinned by
# .gitattributes) and pure ASCII; the Chinese UX prose lives in launch.py.
# macOS: double-click runs it in Terminal (needs the exec bit: git carries
# it in the index; a lost bit is `chmod +x start.command` once).
cd "$(dirname "$0")/monitor" || { echo "monitor/ missing next to this file -- re-clone?"; exit 1; }
if command -v python3 >/dev/null 2>&1; then
    exec python3 launch.py go
fi
exec python launch.py go
