#!/usr/bin/env bash
# Package a small native staticlib through the Android copy step. This uses
# real Cargo output without needing an NDK or a cross toolchain.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir -p .cargo scripts/release src
cp "$here/build-lib-android.sh" "$here/cargo-target-dir.sh" scripts/release/
cat >scripts/cross.sh <<'EOF'
#!/usr/bin/env bash
target=$1
shift
exec cargo "$@" --target "$target"
EOF
chmod +x scripts/cross.sh
cat >Cargo.toml <<'EOF'
[workspace]
[package]
name = "sail-ffi"
version = "0.1.0"
edition = "2021"
[lib]
name = "sail"
crate-type = ["staticlib"]
[profile.dist-mobile]
inherits = "release"
panic = "abort"
EOF
cat >src/lib.rs <<'EOF'
#![no_std]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }
#[no_mangle]
pub extern "C" fn sample() -> u32 { 42 }
EOF
export CARGO_NET_OFFLINE=true SOURCE_DATE_EPOCH=1
unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR
cargo generate-lockfile
target=$(rustc -vV | sed -n 's/^host: //p')
archive=$target/dist-mobile/libsail.a
mkdir -p "target/$target/dist-mobile"
echo stale >"target/$archive"

printf '[build]\ntarget-dir = "configured dir"\n' >.cargo/config.toml
scripts/release/build-lib-android.sh "$target" native out
cmp "configured dir/$archive" out/native/libsail.a

export CARGO_TARGET_DIR="$PWD/override dir"
sed 's/42/43/' src/lib.rs >src/new.rs
mv src/new.rs src/lib.rs
scripts/release/build-lib-android.sh "$target" native out
cmp "$CARGO_TARGET_DIR/$archive" out/native/libsail.a
