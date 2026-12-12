#!/usr/bin/env bash
# Run at the workspace root. Cargo resolves both its environment overrides
# and build.target-dir in Cargo configuration, including relative paths.
set -euo pipefail

cargo metadata --locked --no-deps --format-version 1 |
	python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])'
