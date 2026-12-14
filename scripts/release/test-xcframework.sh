#!/usr/bin/env bash
# Exercise the real Apple packaging path without building the Rust workspace.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export SOURCE_DATE_EPOCH=1700000000
echo 'int sample(void) { return 7; }' >"$work/sample.c"

slice() {
	local dst=$work/lib/$1 sdk=$2 target=$3
	mkdir -p "$dst"
	clang -target "$target" -isysroot "$(xcrun --sdk "$sdk" --show-sdk-path)" \
		-c "$work/sample.c" -o "$dst/sample.o"
	libtool -static -o "$dst/libsail.a" "$dst/sample.o"
}
slice aarch64-apple-ios iphoneos arm64-apple-ios15.0
slice aarch64-apple-ios-sim iphonesimulator arm64-apple-ios15.0-simulator
slice x86_64-apple-ios iphonesimulator x86_64-apple-ios15.0-simulator
slice aarch64-apple-darwin macosx arm64-apple-macos13.0
slice x86_64-apple-darwin macosx x86_64-apple-macos13.0

archive=ship/SailC.xcframework.zip
(
	umask 022
	TZ=UTC "$here/build-apple.sh" 0.1.0 "$work/first" --xcframework "$work"
)
mkdir -p "$work/again/ship"
zip -q -j "$work/again/$archive" "$work/sample.c"
(
	umask 077
	TZ=Asia/Shanghai "$here/build-apple.sh" 0.1.0 "$work/again" --xcframework "$work"
)
cmp "$work/first/$archive" "$work/again/$archive"

python3 - "$work/first/$archive" <<'PY'
import plistlib
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1]) as archive:
    info = plistlib.loads(archive.read("SailC.xcframework/Info.plist"))
    ids = [item["LibraryIdentifier"] for item in info["AvailableLibraries"]]
    assert len(set(ids)) == 3 and ids == sorted(ids), ids
    for entry in archive.infolist():
        assert (entry.external_attr >> 16) & 0o777 == 0o644, entry
        assert entry.date_time == (2023, 11, 14, 22, 13, 20), entry
PY
