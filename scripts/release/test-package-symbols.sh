#!/usr/bin/env bash
# Package two small CLIs in the same output directory, as in a local Apple
# build. Requires the release tools for this host (GNU tar and Xcode on
# macOS, or GNU tar, binutils and Rust's llvm-tools on Linux).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export TMPDIR="$work" SOURCE_DATE_EPOCH=1700000000
echo 'int main(void) { return 0; }' >sample.c

case $(uname -s) in
Darwin)
	for arch in arm64 x86_64; do
		target=${arch/arm64/aarch64}-apple-darwin
		mkdir "$target"
		clang -arch "$arch" -g -c sample.c -o "$target/sample.o"
		clang -arch "$arch" "$target/sample.o" -o "$target/sail"
		dsymutil "$target/sail" -o "$target/sail.dSYM"
		DSYM="$work/$target/sail.dSYM" "$here/package-cli.sh" "$target" 0.1.0 "$target/sail" out
	done
	for target in aarch64-apple-darwin x86_64-apple-darwin; do
		dsym=out/symbols/sail-$target.dSYM
		uuid=$(dwarfdump --uuid "$target/sail" | awk '{ print $2 }')
		[ -n "$uuid" ] && [ -d "$dsym" ] || { echo "missing $dsym or UUID" >&2; exit 1; }
		[ "$(dwarfdump --uuid "$dsym" | awk '{ print $2 }')" = "$uuid" ]
		grep -Fx "sail-0.1.0-$target.tar.gz $uuid" out/ids.txt
	done

	# A stale DSYM override must not associate another binary's UUID with this archive.
	if DSYM="$work/x86_64-apple-darwin/sail.dSYM" "$here/package-cli.sh" \
		aarch64-apple-darwin 0.1.0 aarch64-apple-darwin/sail mismatch 2>err; then
		echo "packaged a CLI with another executable's dSYM" >&2
		exit 1
	fi
	grep -F 'dSYM UUID mismatch' err
	test ! -e mismatch/ids.txt
	test ! -e mismatch/ship/sail-0.1.0-aarch64-apple-darwin.tar.gz
	;;
Linux)
	target=$(rustc -vV | sed -n 's/^host: //p')
	cc -g -Wl,--build-id sample.c -o sail
	for variant in '' router; do
		"$here/package-cli.sh" "$target" 0.1.0 sail out "$variant"
	done
	for build in "$target" "$target-router"; do
		name=sail-0.1.0-$build
		tar -xzf "out/ship/$name.tar.gz"
		symbol=sail-$build.debug
		test -s "out/symbols/$symbol"
		readelf --string-dump=.gnu_debuglink "$name/sail" | grep -F "$symbol"
	done
	;;
*) echo "test-package-symbols: requires macOS or Linux" >&2; exit 2 ;;
esac
