#!/bin/sh
# Check tree, range BASE HEAD, index, message FILE, or text [LABEL] [FILE|-]. See docs/contributing.md.
set -eu
exec python3 "$(dirname "$0")/sensitive-check.py" "$@"
