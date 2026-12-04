#!/usr/bin/env bash
set -euo pipefail

test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test "$(uname -m)" = aarch64
test "$(node --version)" = v26.5.0
work="$RUNNER_TEMP/r3-paired-sp1"
free="$(df --output=avail -B1 "$RUNNER_TEMP" | tail -n 1)"
test "$free" -ge 21474836480
mkdir -m 700 "$work"
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_TERM_COLOR=never
export CARGO_HOME="$work/cargo" CARGO_TARGET_DIR="$work/target"
# Use the hosted Rust installation only to obtain the pinned host Cargo.
RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" rustup toolchain install 1.99.1 --profile minimal
host_cargo="$(rustup which --toolchain 1.99.1 cargo)"
host_rustc="$(rustup which --toolchain 1.99.1 rustc)"
"$host_cargo" --version

reference=research/proving/settlement-claim/testdata/compressed-multiproof-reference.mts
pins=research/proving/r3-smt-bench/paired-sp1-inputs.tsv
node "$reference" --synthetic-manifest > "$work/manifest.tsv"
cmp "$pins" "$work/manifest.tsv"
while IFS=$'\t' read -r profile size sha256 _; do
  input="$work/${profile//\//-}.input"
  node "$reference" --synthetic-input "$profile" | head -c "$((size + 1))" > "$input"
  test "$(wc -c < "$input")" -eq "$size"
  printf '%s  %s\n' "$sha256" "$input" | sha256sum --check --status
done < "$pins"

asset="$work/rust-toolchain.tgz"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --max-time 120 --max-filesize 392952568 \
  'https://github.com/succinctlabs/rust/releases/download/succinct-1.96.0-64bit-v3/rust-toolchain-aarch64-unknown-linux-gnu.tar.gz' \
  --output "$asset"
test "$(wc -c < "$asset")" -eq 392952568
printf '%s  %s\n' 0feb8467a2f3452873f95d03d02f8e1e4b615ae3e0648d59af9307ad8f625adb "$asset" | sha256sum --check --status
mkdir "$work/toolchain"
tar -xzf "$asset" --no-same-owner --no-same-permissions -C "$work/toolchain"
guest_rustc="$work/toolchain/bin/rustc"
printf '%s  %s\n' 630c39503038b55c78a47fdab9f708aa190d8aa71f4ef4849cb32d59a73b8b93 "$guest_rustc" | sha256sum --check --status

target=riscv64im-succinct-zkvm-elf
flags=(-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort
       --cfg 'getrandom_backend="custom"' -C llvm-args=-misched-prera-direction=bottomup
       -C llvm-args=-misched-postra-direction=bottomup "--remap-path-prefix=$GITHUB_WORKSPACE=/src"
       "--remap-path-prefix=$CARGO_HOME=/cargo")
RUSTC="$guest_rustc" CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; printf '%s' "${flags[*]}")" \
  "$host_cargo" build --manifest-path research/proving/sp1-multiproof/Cargo.toml \
    --locked --release --target "$target"

export ZENO_R3_INPUT_DIR="$work"
export ZENO_R3_ELF="$CARGO_TARGET_DIR/$target/release/zeno-sp1-compressed-multiproof"
bytes="$(wc -c < "$ZENO_R3_ELF")"
test "$bytes" -gt 0
test "$bytes" -le 16777216
export ZENO_R3_ELF_SHA256="$(sha256sum "$ZENO_R3_ELF" | cut -d ' ' -f 1)"
printf 'R3_SP1_ELF bytes=%s sha256=%s\n' "$bytes" "$ZENO_R3_ELF_SHA256"

RUSTC="$host_rustc" "$host_cargo" test --manifest-path research/proving/sp1-plonk/execution-check/Cargo.toml \
  --locked --release --no-run
timeout 360 env RUSTC="$host_rustc" "$host_cargo" test \
  --manifest-path research/proving/sp1-plonk/execution-check/Cargo.toml --locked --release \
  r3::paired_smt_guest_matches_pinned_public_values -- --exact --ignored --nocapture
