# Public R7 proof inputs

Download the [verified input artifact](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47309575369/artifacts/15828347714) and
check its [archive SHA-256 and per-file manifest](proof-input-bundle-results.json).
The archive remains available through 2027-01-03. The
[build workflow](../../../.github/workflows/r7-proof-inputs.yml) rebuilds the
same files from pinned sources and checks the downloaded artifact on a
second hosted runner. The first download used an extra directory level.
The corrected extraction verified the same archive without rebuilding the
inputs. Run the workflow from a fork to obtain a fresh artifact.

Verify the extracted files with the checked-in script.

    python3 -B research/proving/helios-release-execution/proof-input-bundle.py EXTRACTED_DIRECTORY

Choose the fixture rows in helios-frames.txt by label. The file supplies the
canonical policy, public journal SHA-256 and exact public journal bytes.

| Fixture labels | Input file | Guest file |
| --- | --- | --- |
| current/light-client | gloas_current.cbor | light_client.elf |
| current/execution-header | gloas_current.cbor | execution_header.elf |
| transition/light-client | gloas_transition.cbor | light_client.elf |
| transition/execution-header | gloas_transition.cbor | execution_header.elf |

The pinned SP1 Helios SDK uses the raw CBOR bytes as one stdin item. Set up
the chosen guest with SP1 v6.8.1 and compare its program key with the
[source-profile record](source-profile-results.json). Use the published
PLONK profile, compare proof public values with the selected journal and
retain the wrapped proof bytes. The existing PLONK runner guidance gives
64 GiB of effective memory as the minimum. The fixture has its own native
proof measurement gate.

Use verifier.elf with the [Helios proof replay command](../sp1-plonk/v681-wrapper-replay/helios-replay.md)
to validate a matching 964-byte wrapped proof.

## Upstream source and license notices

The source-bound guests are based on the pinned
[SP1 Helios package](https://github.com/succinctlabs/sp1-helios/blob/0dd8749f1e6c2c2302cd92931f8af63a6330af08/Cargo.toml)
which declares MIT. The source build uses
[the published patch](helios-v130-source-journal.patch). The verifier guest
uses the pinned SP1 source. SP1 provides the upstream
[MIT license](https://github.com/succinctlabs/sp1/blob/c84ada1ed5911f28c4d3c9d0ed2f9e6cd7edb824/LICENSE-MIT)
and [Apache 2.0 license](https://github.com/succinctlabs/sp1/blob/c84ada1ed5911f28c4d3c9d0ed2f9e6cd7edb824/LICENSE-APACHE).
