#!/usr/bin/env bash
# Repackage one version into an existing output. No external downloads or SDK.
set -euo pipefail
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root"/{bin,scripts/release,tmp,out/ship,inputs,libs}
cp "$(dirname "$0")"/package-{aar,cli}.sh "$root/scripts/release/"
cd "$root"
export TMPDIR=$root/tmp PATH=$root/bin:$PATH SOURCE_DATE_EPOCH=1700000000
touch LICENSE THIRD_PARTY_LICENSES.md sail.exe
cat >scripts/release/split-symbols.sh <<'STUB'
#!/bin/sh
mkdir -p "$2"
touch "$2/${3:-${1##*/}}.debug"
echo build
STUB
chmod +x scripts/release/split-symbols.sh

# Provide local copies of the Windows inputs.
mkdir -p wintun/bin/amd64
touch wintun/LICENSE.txt wintun/bin/amd64/wintun.dll
zip -qr wintun.zip wintun
export WINTUN_VERSION=fixture WINTUN_SHA256=$(sha256sum wintun.zip | cut -d' ' -f1)
printf '#!/bin/sh\necho "GNU tar"\n' >bin/gtar
printf '#!/bin/sh\ncp wintun.zip "$3"\n' >bin/curl

# Minimal AAR from Gradle with four checked ABIs.
export AGP_VERSION=fixture NDK_PATH=$root/ndk
llvm=$NDK_PATH/toolchains/llvm/prebuilt/fixture/bin
android=$root/bindings/kotlin/android
mkdir -p "$llvm" "$android/build/outputs/aar" io/github/peakpassvpn/sail
echo 'Pkg.Revision = 1' >"$NDK_PATH/source.properties"
for abi in arm64-v8a armeabi-v7a x86_64 x86; do
  mkdir -p "inputs/jni/$abi"
  touch "inputs/jni/$abi/libsail_jni.so"
done
touch io/github/peakpassvpn/sail/{Native,PlatformBridge,EventSink,SailException}.class
zip -qr inputs/classes.jar io
touch "$android/consumer-rules.pro" inputs/proguard.txt
(cd inputs && zip -qr "$android/build/outputs/aar/fixture-release.aar" .)
printf '#!/bin/sh\nexit 0\n' >bin/gradle
printf '#!/bin/sh\necho JNI_OnLoad\necho Java_io_github_peakpassvpn_sail_Native_instanceNew\n' >"$llvm/llvm-nm"
printf '#!/bin/sh\necho .debug_line\n' >"$llvm/llvm-readelf"
chmod +x bin/* "$llvm"/*

check() {
  local archive=out/ship/$1
  shift
  "$@" >log
  cp "$archive" original
  touch obsolete.class
  zip -q "$archive" obsolete.class
  "$@" >log
  cmp original "$archive"
  # Simulate a compression failure without touching the last good archive.
  printf '#!/bin/sh\nexit 6\n' >bin/zip
  chmod +x bin/zip
  if "$@" >log; then echo 'expected zip failure'; exit 1; fi
  rm bin/zip
  cmp original "$archive"
}
check sail-1.0.aar bash scripts/release/package-aar.sh 1.0 libs out
check sail-1.0-windows.zip bash scripts/release/package-cli.sh windows 1.0 sail.exe out
