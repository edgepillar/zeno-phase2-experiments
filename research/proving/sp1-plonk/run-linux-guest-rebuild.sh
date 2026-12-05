#!/usr/bin/env bash
set -euo pipefail

root="$1"
executor="$2"
export GOTOOLCHAIN=local GOWORK=off
EXECUTOR_SHA=a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f
RELEASE_SOURCE_SHA=c941b6cd62f818a4f283d9f2121736dc338aae61
MANIFEST_SHA=e46baf02d1dcfd5e52fb86290d130d19318a5791e51344ac6d74202de5c3afb4
TOOLCHAIN_SHA=0feb8467a2f3452873f95d03d02f8e1e4b615ae3e0648d59af9307ad8f625adb

test "$(git -C "$root" rev-parse HEAD)" = "$GITHUB_SHA"
test "$(git -C "$executor" rev-parse HEAD)" = "$EXECUTOR_SHA"
test "$(go env GOOS)/$(go env GOARCH)" = linux/arm64
if ! git -C "$root" cat-file -e "$RELEASE_SOURCE_SHA^{commit}"; then
  git -C "$root" fetch --no-tags --depth=1 \
    https://github.com/edgepillar/zeno-phase2-experiments.git "$RELEASE_SOURCE_SHA"
fi
git -C "$root" cat-file -e "$RELEASE_SOURCE_SHA^{commit}"
free="$(df --output=avail -B1 /tmp | tail -n 1)"
test "$free" -ge 21474836480
work=/tmp/zeno-sp1-guest-release
mkdir -m 700 "$work"
compiler="$work/deployment-compiler"
wasm="$executor/plugins/wasm"
table="$wasm/internal/module/wasm-gas-table-v1.json"
mkdir -p "$compiler/plugins/wasm/"{internal/module,internal/engine,compiler}
cp "$executor"/{go.mod,go.sum} "$compiler/"
for file in "$wasm/internal/module/"*.go; do
  case "$file" in
    *_test.go) continue ;;
  esac
  cp "$file" "$compiler/plugins/wasm/internal/module/"
done
cp "$table" "$compiler/plugins/wasm/internal/module/wasm-gas-table-v1.json"
cp "$wasm/internal/engine/compile.go" "$compiler/plugins/wasm/internal/engine/"
git -C "$root" show "$RELEASE_SOURCE_SHA:research/proving/sp1-wasm/testdata/executor-compiler-main.go" \
  > "$compiler/plugins/wasm/compiler/main.go"
(
  cd "$compiler"
  GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -mod=readonly -trimpath \
    -buildvcs=false -ldflags='-s -w -buildid=' \
    -o "$work/deploy-compiler.wasm" ./plugins/wasm/compiler
)
GUEST_WORK="$work"
GAS_TABLE="$table"
rustup toolchain install 1.99.1 --profile minimal
asset="$GUEST_WORK/succinct-linux.tgz"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --max-time 120 --max-filesize 392952568 \
  'https://github.com/succinctlabs/rust/releases/download/succinct-1.96.0-64bit-v3/rust-toolchain-aarch64-unknown-linux-gnu.tar.gz' \
  --output "$asset"
test "$(wc -c < "$asset")" -eq 392952568
printf '%s  %s\n' "$TOOLCHAIN_SHA" "$asset" | sha256sum --check
mkdir "$GUEST_WORK/toolchain"
tar -xzf "$asset" --no-same-owner --no-same-permissions -C "$GUEST_WORK/toolchain"
test -x "$GUEST_WORK/toolchain/bin/rustc"
(
  cd "$GUEST_WORK/toolchain"
  printf '%s  bin/rustc\n' 630c39503038b55c78a47fdab9f708aa190d8aa71f4ef4849cb32d59a73b8b93 | sha256sum --check
)
HOST_CARGO="$(rustup which --toolchain 1.99.1 cargo)"
mkdir -m 700 "$GUEST_WORK/build"
harness="$root/research/proving/sp1-plonk"
python3 -B "$harness/build_guest.py" "$harness/checkpoint-tail-handoff.json" \
  "$MANIFEST_SHA" "$root" "$RELEASE_SOURCE_SHA" "$GAS_TABLE" "$GUEST_WORK/deploy-compiler.wasm" \
  --profile linux-rebuild --standalone-sources --scratch "$GUEST_WORK/build" \
  --build-tools "$HOST_CARGO" "$GUEST_WORK/toolchain/bin/rustc" --emit-elf \
  | head -c 8517545 > "$GUEST_WORK/candidate.elf"
test "$(wc -c < "$GUEST_WORK/candidate.elf")" -eq 8517544
printf '%s  %s\n' 1df75c502358f04309fa002df6890b87233d2aa3266e8582fe6190fa32307ba5 \
  "$GUEST_WORK/candidate.elf" | sha256sum --check
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  printf 'elf=%s\n' "$GUEST_WORK/candidate.elf" >> "$GITHUB_OUTPUT"
fi
