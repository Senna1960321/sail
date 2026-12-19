#!/usr/bin/env bash
# Check the AAR validation paths without an SDK, Gradle or an NDK.
set -euo pipefail
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export TMPDIR=$root/tmp PATH=$root/bin:$PATH
export NDK_PATH=$root/ndk AGP_VERSION=fixture SOURCE_DATE_EPOCH=1700000000
android=$root/bindings/kotlin/android
llvm=$NDK_PATH/toolchains/llvm/prebuilt/fixture/bin
mkdir -p "$TMPDIR" "$root/bin" "$root/scripts/release" "$root/libs" "$llvm" \
  "$android/build/outputs/aar" "$root/aar" "$root/classes/io/github/peakpassvpn/sail"
cp "$(dirname "$0")/package-aar.sh" "$root/scripts/release/"
cd "$root"
touch LICENSE THIRD_PARTY_LICENSES.md "$android/consumer-rules.pro" aar/proguard.txt
echo 'Pkg.Revision = 1' >"$NDK_PATH/source.properties"
for abi in arm64-v8a armeabi-v7a x86_64 x86; do
  mkdir -p "aar/jni/$abi"
  touch "aar/jni/$abi/libsail_jni.so"
done
for class in Native PlatformBridge EventSink SailException; do
  touch "classes/io/github/peakpassvpn/sail/$class.class"
done
(cd classes && zip -q -r ../aar/classes.jar io)
(cd aar && zip -q -r "$android/build/outputs/aar/fixture-release.aar" .)

printf '#!/bin/sh\nexit 0\n' >bin/gradle
cat >scripts/release/split-symbols.sh <<'STUB'
#!/bin/sh
mkdir -p "$2"
touch "$2/${3:-libsail_jni.so}.debug"
echo test-id
STUB
cat >"$llvm/llvm-nm" <<'STUB'
#!/bin/sh
[ "$MODE" = no_load ] || echo '0001 T JNI_OnLoad'
case $MODE in
  missing) exit 0 ;;
  extra) echo '0003 T unexpected' ;;
esac
echo '0002 T Java_io_github_peakpassvpn_sail_Native_instanceNew'
if [ "$MODE" = nm ]; then exit 6; fi
STUB
cat >"$llvm/llvm-readelf" <<'STUB'
#!/bin/sh
case "$1:$MODE" in
  -d:dynamic) exit 7 ;;
  -d:shared) echo 'NEEDED libc++_shared.so' ;;
  -S:sections) echo '.debug_line'; exit 8 ;;
  -S:*) echo '.debug_line' ;;
esac
STUB
chmod +x bin/gradle "$llvm"/* scripts/release/split-symbols.sh
for mode in valid nm dynamic sections missing no_load extra shared; do
  if MODE=$mode bash scripts/release/package-aar.sh 1.0 libs "$mode" >"$mode.log" 2>&1; then
    if [ "$mode" != valid ]; then echo "unexpectedly accepted $mode"; exit 1; fi
    test -s "$mode/ship/sail-1.0.aar"
  else
    if [ "$mode" = valid ]; then cat "$mode.log"; exit 1; fi
    test ! -e "$mode/ship/sail-1.0.aar"
  fi
done
