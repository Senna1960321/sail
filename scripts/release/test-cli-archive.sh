#!/usr/bin/env bash
# Run the real packager with a local split-symbols fixture and failure injection.
set -euo pipefail
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root"/{bin,scripts/release,packaging/systemd,docs,tmp}
cp "$(dirname "$0")/package-cli.sh" "$root/scripts/release/"
cd "$root"
export PATH="$root/bin:$PATH" SOURCE_DATE_EPOCH=1700000000
touch LICENSE THIRD_PARTY_LICENSES.md docs/systemd-deployment.md
REAL_GZIP=$(command -v gzip)
REAL_MKTEMP=$(command -v mktemp)
export REAL_GZIP REAL_MKTEMP
cat >bin/mktemp <<'STUB'
#!/bin/sh
# Keep even a bare mktemp -d inside the fixture.
if [ "$#" = 1 ] && [ "$1" = -d ]; then
  exec "$REAL_MKTEMP" -d "$TMPDIR/build.XXXXXX"
fi
exec "$REAL_MKTEMP" "$@"
STUB
export TMPDIR=$root/tmp
cat >scripts/release/split-symbols.sh <<'STUB'
#!/bin/sh
set -eu
name=${3:-${1##*/}}
if [ "${DSYM_FIXTURE:-}" = yes ]; then
  mkdir "$2/$name.dSYM"
  cp "$1" "$2/$name.dSYM/object"
else
  cp "$1" "$2/$name.debug"
fi
echo build
STUB
cat >bin/gtar <<'STUB'
#!/bin/sh
if [ "$1" = --version ]; then echo "GNU tar"; exit 0; fi
if [ "${FAIL:-}" = tar ]; then printf partial; exit 17; fi
# Use the host tar with just the input directory, including on macOS.
for dir; do :; done
exec tar -cf - "$dir"
STUB
cat >bin/gzip <<'STUB'
#!/bin/sh
if [ "${FAIL:-}" = gzip ]; then cat >/dev/null; printf partial; exit 19; fi
exec "$REAL_GZIP" "$@"
STUB
chmod +x scripts/release/split-symbols.sh bin/*

target=x86_64-unknown-linux-gnu
out='cli output'
package() { bash scripts/release/package-cli.sh "$target" 1.0 sail "$out"; }
echo original >sail
package
cp -R "$out" original
echo replacement >sail
for tool in tar gzip; do
  if FAIL=$tool package; then echo "expected $tool failure" >&2; exit 1; fi
  diff -r original "$out"
done

package
member=sail-1.0-$target
tar -xOzf "$out/ship/$member.tar.gz" "$member/sail" | cmp sail -
cmp sail "$out/symbols/sail-$target.debug"
if cmp -s "original/$target.sha256" "$out/$target.sha256"; then
  echo "comparison hash did not change" >&2; exit 1
fi
[ -z "$(ls -A tmp)" ]
out=empty
if FAIL=tar package; then echo 'expected initial archive failure' >&2; exit 1; fi
[ -z "$(find empty -type f)" ]
[ -z "$(ls -A tmp)" ]

# Apple symbols are bundles, not plain files. Replacing one must not
# leave stale entries, nest a bundle or disturb a different target.
out='mac output'
target=aarch64-apple-darwin
DSYM_FIXTURE=yes package
bundle="$out/symbols/sail-$target.dSYM"
touch "$bundle/stale" "$out/symbols/sail-other.debug"
echo newer >sail
DSYM_FIXTURE=yes package
[ -e "$out/symbols/sail-other.debug" ] && [ ! -e "$bundle/stale" ] || exit 1
cmp sail "$bundle/object"
[ -z "$(find "$out" -name '.package.*')" ]
