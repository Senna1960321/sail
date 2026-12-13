#!/usr/bin/env bash
# Builds sail-cli for a release target and packages it; the release
# workflow runs it twice for the reproducibility check.
#
#   scripts/release/build-cli.sh <target> <version> <out dir> [router]
#
# Needs SOURCE_DATE_EPOCH, and the cross toolchain installed.

set -euo pipefail

target=$1
version=$2
out=$3

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

: "${SOURCE_DATE_EPOCH:?}"
CFG_COMMIT_HASH=$(git log --pretty=format:'%h' -n 1)
CFG_COMMIT_DATE=$(git log --format="%ci" -n 1)
# No build machine's paths in what ships.
SAIL_RUSTFLAGS="--remap-path-prefix=$ROOT=/sail"
SAIL_RUSTFLAGS+=" --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
SAIL_RUSTFLAGS+=" --remap-path-prefix=$(rustc --print sysroot)=/rust"
# The musl cross linkers can omit the ELF note by default. Keep a
# deterministic ID in both the stripped executable and its debug file.
case $target in
*-linux-musl*) SAIL_RUSTFLAGS+=" -C link-arg=-Wl,--build-id=sha1" ;;
esac
export CFG_COMMIT_HASH CFG_COMMIT_DATE SAIL_RUSTFLAGS

# A router build: every feature, sized by the dist-router profile, with
# musl's allocator (no mimalloc: it holds less memory); on mipsel linked
# statically (+crt-static), whose libc a router's may not be.
variant=${4:-}
profile=dist
features=()
case $variant in
'') ;;
router)
	profile=dist-router
	features=(--no-default-features)
	case $target in
	mipsel-*) SAIL_RUSTFLAGS+=" -C target-feature=+crt-static" ;;
	esac
	;;
*) echo "build-cli: unknown variant: $variant" >&2 && exit 2 ;;
esac
scripts/cross.sh "$target" build --locked --profile "$profile" -p sail-cli ${features[@]+"${features[@]}"}
case $target in
*windows*) built=target/$target/$profile/sail.exe ;;
*) built=target/$target/$profile/sail ;;
esac
case $target in
mipsel-*)
	file "$built" | grep -q 'statically linked' ||
		{ echo "build-cli: $built is not statically linked: $(file "$built")" >&2; exit 1; }
	;;
esac
scripts/release/package-cli.sh "$target" "$version" "$built" "$out" "$variant"
