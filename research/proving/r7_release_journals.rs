// Positive execution controls for the committed Helios v1.3.0 guest binaries.
use std::fmt::Write as _;

use alloy::sol_types::SolType;
use alloy_primitives::U256;
use sp1_helios_primitives::types::{ExecutionHeaderProofOutputs, ProofInputs, ProofOutputs};
use sp1_sdk::{Elf, Prover, ProverClient, SP1Stdin};

const CURRENT: &[u8] = include_bytes!("fixtures/gloas_current.cbor");
const TRANSITION: &[u8] = include_bytes!("fixtures/gloas_transition.cbor");
const LIGHT_CLIENT: &[u8] = include_bytes!("../../elf/light_client");
const EXECUTION_HEADER: &[u8] = include_bytes!("../../elf/execution_header");

#[tokio::test]
async fn execute_released_helios_journals() {
    let client = ProverClient::builder().cpu().build().await;
    for (name, fixture) in [("current", CURRENT), ("transition", TRANSITION)] {
        let inputs: ProofInputs = serde_cbor::from_slice(fixture).expect("Read the pinned CBOR fixture");
        let header = inputs.execution_header.as_ref().expect("Finalized execution header");
        let previous_slot = inputs.store.finalized_header.beacon().slot;
        let expected_slot = inputs.finality_update.finalized_header().beacon().slot;

        for (mode, elf) in [("light-client", LIGHT_CLIENT), ("execution-header", EXECUTION_HEADER)] {
            let mut stdin = SP1Stdin::new();
            stdin.write_slice(fixture);
            let (public, report) = client.execute(Elf::Static(elf), stdin).await.expect("Run the released guest");
            assert_eq!(report.exit_code, 0);
            let (previous, finalized, root, block_number, storage) = if mode == "light-client" {
                let output = ProofOutputs::abi_decode(public.as_slice()).expect("Decode the light-client journal");
                (output.prevHead, output.newHead, output.executionStateRoot, output.executionBlockNumber, output.storageSlots)
            } else {
                let output = ExecutionHeaderProofOutputs::abi_decode(public.as_slice()).expect("Decode the execution-header journal");
                assert_eq!(output.executionBlockHash, header.hash_slow());
                assert_eq!(output.executionReceiptsRoot, header.receipts_root);
                (output.prevHead, output.newHead, output.executionStateRoot, output.executionBlockNumber, output.storageSlots)
            };
            assert_eq!(previous, U256::from(previous_slot));
            assert_eq!(finalized, U256::from(expected_slot));
            assert_eq!(root, header.state_root);
            assert_eq!(block_number, U256::from(header.number));
            assert!(!storage.is_empty());
            let mut encoded = String::with_capacity(2 * public.as_slice().len());
            for byte in public.as_slice() {
                write!(&mut encoded, "{byte:02x}").unwrap();
            }
            println!("R7_RELEASE_JOURNAL {name} {mode} {encoded}");
        }
    }
}
