#!/bin/sh
# Strata monorepo ROOT updater (v1.1.0): one-key repo update.
# Anchors on this file's own folder (the tool anchors on its own path),
# so it works from any cwd. Never touches local settings or a router.
# Interpreter adoption is a BEHAVIOR test, not a PATH lookup: the
# Microsoft Store python3 stub resolves happily, prints nothing, and
# exits 49 (L1b-P4-2) -- a dead interpreter must never silence the
# button. A name that cannot run `python -c ""` is not adopted; when
# none works, the failure gets its own line and the environment exit
# code (2), never silence.
cd "$(dirname "$0")" || exit 2
if command -v python3 >/dev/null 2>&1 && python3 -c "" >/dev/null 2>&1; then
  python3 update.py
elif command -v python >/dev/null 2>&1 && python -c "" >/dev/null 2>&1; then
  python update.py
else
  echo "no working python3 or python found on PATH" >&2
  exit 2
fi
