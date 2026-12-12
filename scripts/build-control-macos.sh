#!/bin/sh
# Build only. No install, service changes, signing identity or network enrollment.
set -eu
cd "$(dirname "$0")/.."
test "$(uname -sm)" = "Darwin arm64"
test "$(rustc --version | cut -d' ' -f2)" = 1.94.1
test "$("${ZIG:-zig}" version)" = 0.16.0
test "$(git rev-parse HEAD:vendor/ghostty)" = "$(git -C vendor/ghostty rev-parse HEAD)"
test -z "$(git status --porcelain --untracked-files=no)"
export HC_CONTROL_PIN=input-control-v1-rc3 MACOSX_DEPLOYMENT_TARGET=14.0
# Avoid misaligned LINKEDIT in stripped host proc macros on newer macOS SDKs.
export CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP=none
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
unset CARGO_ENCODED_RUSTFLAGS
sysroot=$(rustc --print sysroot)
case "$PWD$CARGO_HOME$HOME$sysroot" in *" "*) echo "Build under a path without spaces." >&2; exit 1 ;; esac
export RUSTFLAGS="--remap-path-prefix=$HOME=/home/build --remap-path-prefix=$sysroot=/src/rust --remap-path-prefix=$PWD=/src/core --remap-path-prefix=$CARGO_HOME=/src/cargo"
# Omit the Mach-O debug map from the final link only. Its object paths
# include temporary compiler directories and bypass Rust path remapping.
cargo rustc --locked --release -p herdr-core --bin herdr-core -- -C link-arg=-Wl,-S
bin="${CARGO_TARGET_DIR:-target}/release/herdr-core"
test "$(lipo -archs "$bin")" = arm64
codesign --verify --strict "$bin"
otool -l "$bin" | awk '$1=="minos"{print; found=1; if ($2+0>14.0) exit 1} END{if(!found)exit 1}'
# The default macOS strings scan can skip the symbol string table.
if LC_ALL=C /usr/bin/grep -aFq '/Users/' "$bin"; then
    echo "Unexpected local home path in binary." >&2
    exit 1
else
    test "$?" -eq 1 || exit 1
fi
shasum -a 256 "$bin"
