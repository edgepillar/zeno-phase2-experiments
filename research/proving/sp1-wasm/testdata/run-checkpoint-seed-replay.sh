#!/usr/bin/env bash
set -euo pipefail

testdata="$GITHUB_WORKSPACE/experiments/research/proving/sp1-wasm/testdata"
client="$GITHUB_WORKSPACE/client-reference"
sdk="$GITHUB_WORKSPACE/sdk-reference"
gas_table="$GITHUB_WORKSPACE/executor-reference/plugins/wasm/internal/module/wasm-gas-table-v1.json"
test "$(node --version)" = v26.5.0
test "$(git -C "$client" rev-parse HEAD)" = 62e07ed81b1fa561274847bf7e198ce5c7af5aac
test "$(git -C "$sdk" rev-parse HEAD)" = 75cd2565bd388c1df6b441bfcc1670e8da483c77
case "$FRESH_SEEDS" in
  "$RUNNER_TEMP"/checkpoint-seed-export.*/seeds) ;;
  *) echo 'Expected the seed directory from the export step' >&2; exit 1 ;;
esac
test -d "$FRESH_SEEDS" && test ! -L "$FRESH_SEEDS"

(
  cd "$sdk"
  printf '%s  %s\n' 3adca8ae74a5435dfad4a4150b040088b88fa7c68a148785a47bc1c8b3836caf package-lock.json | sha256sum --check
  npm ci --ignore-scripts --no-audit --no-fund --no-progress
  npm run build:esm --ignore-scripts
  git diff --exit-code
)
(
  cd "$client"
  printf '%s  %s\n' 10e542f28259a48a39791306c817abb2625b947bd94e4d5b40a681c27ffd9ffa package-lock.json | sha256sum --check
  # Resolve the Git dependency over public HTTPS in the credential-free job.
  GIT_CONFIG_COUNT=2 \
    GIT_CONFIG_KEY_0=url.https://github.com/.insteadOf GIT_CONFIG_VALUE_0=ssh://git@github.com/ \
    GIT_CONFIG_KEY_1=url.https://github.com/.insteadOf GIT_CONFIG_VALUE_1=git@github.com: \
    npm ci --ignore-scripts --no-audit --no-fund --no-progress
  git diff --exit-code
)


# The locked Git dependency has no dist directory when lifecycle scripts are disabled.
# Use the ESM build from the same separately verified SDK revision.
client_sdk="$client/node_modules/znn-typescript-sdk"
test -f "$client_sdk/package.json"
test -f "$sdk/dist/index.js"
test ! -e "$client_sdk/dist"
cp -R "$sdk/dist" "$client_sdk/dist"

work="$(mktemp -d "$RUNNER_TEMP/checkpoint-draft-replay.XXXXXX")"
node --import "$client/node_modules/tsx/dist/loader.mjs" \
  "$testdata/prepare-shortened-batch-replay.mjs" "$client" "$sdk" "$gas_table" \
  --checkpoint-tail-draft stream --seed-files \
  "$FRESH_SEEDS/batch-main.witness" "$FRESH_SEEDS/batch-main.public" "$FRESH_SEEDS/batch-resume.public" \
  | head -c 3781 > "$work/draft.stream"

python3 -B - "$testdata/checkpoint-tail-seeds/manifest.json" "$FRESH_SEEDS" "$work/draft.stream" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

manifest_path, seed_path, draft = map(Path, sys.argv[1:])
manifest = json.loads(manifest_path.read_bytes())
expected_inputs = manifest["inputs"]
expected_outputs = manifest["expected_outputs"]

def pin(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

seeds = {}
for name, expected in expected_inputs.items():
    path = seed_path / name
    assert path.is_file() and not path.is_symlink() and path.stat().st_size == expected["bytes"]
    seeds[name] = pin(path.read_bytes())
assert seeds == expected_inputs

witness_bytes = expected_outputs["shortened-tail.draft.witness"]["bytes"]
claim_bytes = expected_outputs["shortened-tail.draft.public"]["bytes"]
assert draft.stat().st_size == witness_bytes + claim_bytes
stream = draft.read_bytes()
artifacts = {
    "shortened-tail.draft.witness": pin(stream[:witness_bytes]),
    "shortened-tail.draft.public": pin(stream[witness_bytes:]),
}
assert artifacts == expected_outputs
print("SEED_REPLAY_RESULT " + json.dumps({
    "status": "MATCH", "node": manifest["runtime"]["node"], "input_source": "SAME_JOB_FRESH_GO_EXPORT",
    "inputs": seeds, "outputs": artifacts, "stream": pin(stream),
}, sort_keys=True))
PY

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  printf 'draft=%s\n' "$work/draft.stream" >> "$GITHUB_OUTPUT"
fi
