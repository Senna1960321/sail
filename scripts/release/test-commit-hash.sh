#!/usr/bin/env bash
# Exercise each release entry point up to Cargo, without cross toolchains.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export SOURCE_DATE_EPOCH=1700000000 SAIL_CROSS_DIR="$work/cross" TMPDIR="$work"
unset SAIL_COMMIT CFG_COMMIT_HASH

# Capture the build input (including sail/build.rs's Git fallback) and stop
# before compiling, copying or packaging any artifacts.
cat >"$work/cargo" <<'EOF'
#!/bin/sh
if [ "$1" = metadata ]; then
	echo '{"target_directory":"target"}'
	exit 0
fi
echo "${CFG_COMMIT_HASH:-$(git rev-parse --short HEAD)}"
exit 72
EOF
chmod +x "$work/cargo"
export PATH="$work:$PATH"
expected=$(git -C "$here" rev-parse HEAD | cut -c 1-7)

check() {
	local observed status=0
	observed=$("$@") || status=$?
	if [ "$status" != 72 ] || [ "$observed" != "$expected" ]; then
		echo "$1: expected $expected, got $observed (status $status)" >&2
		exit 1
	fi
}

export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.abbrev
for width in 7 12; do
	export GIT_CONFIG_VALUE_0=$width
	check "$here/build-cli.sh" x86_64-unknown-linux-musl 0.1.0 "$work/out"
	check "$here/build-apple.sh" 0.1.0 "$work/out" --slice aarch64-apple-darwin cli
	check "$here/build-lib-android.sh" aarch64-linux-android arm64-v8a "$work/out"
done
