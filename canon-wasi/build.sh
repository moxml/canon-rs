#!/usr/bin/env bash
# Build canon-wasi for wasm32-wasip1 with the vendored leptris engine.
#
# Usage:
#   WASI_SDK=/path/to/wasi-sdk-35.0-<host> canon-wasi/build.sh
#
# Requirements: the wasm32-wasip1 Rust target (`rustup target add
# wasm32-wasip1`) and a wasi-sdk install (clang, ar and the wasi sysroot)
# for the host. Output:
#   canon-wasi/target/wasm32-wasip1/release/canon-wasi.wasm
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
wasi_sdk="${WASI_SDK:?set WASI_SDK to a wasi-sdk install directory}"

# leptris's vendored build emits `cargo:rustc-link-lib=m` on every target
# except Windows, macOS and iOS. WASI libc has no separate libm (its math
# functions live in libc.a; wasi-sdk ships an empty placeholder libm.a)
# and the Rust wasm32-wasip1 sysroot ships none, so even leptris's own
# cdylib link fails with "unable to find library -lm". RUSTFLAGS apply to
# every crate in the graph: point -L at a directory holding the same
# empty archive (nothing but the `!<arch>\n` magic). -lc still resolves
# from the Rust sysroot's libc.a.
libm_dir="${script_dir}/target/wasi-libm"
mkdir -p "${libm_dir}"
printf '!<arch>\n' > "${libm_dir}/libm.a"

export CC_wasm32_wasip1="${wasi_sdk}/bin/clang"
export AR_wasm32_wasip1="${wasi_sdk}/bin/ar"
export RANLIB_wasm32_wasip1="${wasi_sdk}/bin/ranlib"
export RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-L native=${libm_dir}"

exec cargo build --manifest-path "${script_dir}/Cargo.toml" \
  --target wasm32-wasip1 --release --features vendored
