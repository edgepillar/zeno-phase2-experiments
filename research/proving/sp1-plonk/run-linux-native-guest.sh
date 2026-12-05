#!/usr/bin/env bash
set -euo pipefail

root="$1"
executor="$2"
target=riscv64im-succinct-zkvm-elf
toolchain_bytes=392952568
toolchain_sha=0feb8467a2f3452873f95d03d02f8e1e4b615ae3e0648d59af9307ad8f625adb
rustc_sha=630c39503038b55c78a47fdab9f708aa190d8aa71f4ef4849cb32d59a73b8b93
executor_sha=a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f

test "$(uname -s)/$(uname -m)" = Linux/aarch64
test "$(git -C "$root" rev-parse HEAD)" = "$GITHUB_SHA"
test "$(git -C "$executor" rev-parse HEAD)" = "$executor_sha"
free="$(df --output=avail -B1 "$RUNNER_TEMP" | tail -n 1)"
test "$free" -ge 21474836480
work="$(mktemp -d "$RUNNER_TEMP/native-rust-guest.XXXXXX")"
mkdir -m 700 "$work/toolchain" "$work/tmp"
asset="$work/succinct-linux.tgz"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --max-time 120 --max-filesize "$toolchain_bytes" \
  'https://github.com/succinctlabs/rust/releases/download/succinct-1.96.0-64bit-v3/rust-toolchain-aarch64-unknown-linux-gnu.tar.gz' \
  --output "$asset"
test "$(wc -c < "$asset")" -eq "$toolchain_bytes"
printf '%s  %s\n' "$toolchain_sha" "$asset" | sha256sum --check
tar -xzf "$asset" --no-same-owner --no-same-permissions -C "$work/toolchain"
compiler="$work/toolchain/bin/rustc"
test -x "$compiler"
printf '%s  %s\n' "$rustc_sha" "$compiler" | sha256sum --check
host_cargo="$(rustup which --toolchain 1.99.1 cargo)"
gas_table="$executor/plugins/wasm/internal/module/wasm-gas-table-v1.json"

flags=(
  -C passes=lower-atomic -C link-arg=--image-base=2013265920
  -C panic=abort --cfg 'getrandom_backend="custom"'
  -C llvm-args=-misched-prera-direction=bottomup
  -C llvm-args=-misched-postra-direction=bottomup
  "--remap-path-prefix=$work=/build" "--remap-path-prefix=$root=/src"
)
printf -v encoded_flags '%s\x1f' "${flags[@]}"
export TMPDIR="$work/tmp" LC_ALL=C RUSTC="$compiler"
export CARGO_HOME="$work/cargo-home" CARGO_TARGET_DIR="$work/target"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 CARGO_PROFILE_RELEASE_DEBUG=0
export CARGO_PROFILE_RELEASE_SPLIT_DEBUGINFO=off
export CARGO_ENCODED_RUSTFLAGS="${encoded_flags%$'\x1f'}"
export ZENO_EXECUTOR_GAS_TABLE="$gas_table" ZENO_BATCH_NETWORK_NAME=admission-fixture
cd "$root/research/proving/sp1-wasm"
"$host_cargo" build --locked --release --target "$target" -p zeno-sp1-wasm-guest

elf="$CARGO_TARGET_DIR/$target/release/zeno-sp1-wasm-guest"
test -f "$elf"
test ! -L "$elf"
bytes="$(wc -c < "$elf")"
test "$bytes" -gt 0
test "$bytes" -le 16777216
digest="$(sha256sum "$elf" | cut -d' ' -f1)"
printf 'R2_NATIVE_LINUX_ELF commit=%s bytes=%s sha256=%s rustc_sha256=%s\n' \
  "$GITHUB_SHA" "$bytes" "$digest" "$rustc_sha"
printf 'elf=%s\nsha256=%s\n' "$elf" "$digest" >> "$GITHUB_OUTPUT"
