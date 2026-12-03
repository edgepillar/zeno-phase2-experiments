#![no_main]

sp1_zkvm::entrypoint!(main);

fn main() {
    let witness = sp1_zkvm::io::read_vec();
    let public = if witness.starts_with(zeno_phase1_wasm::BATCH_WITNESS)
        || witness.starts_with(zeno_phase1_wasm::BATCH_WITNESS_V2)
    {
        let network = option_env!("ZENO_BATCH_NETWORK_NAME").expect("batch guest network name");
        zeno_phase1_wasm::replay_batch(&witness, network.as_bytes())
    } else if witness.starts_with(zeno_phase1_wasm::ADMITTED_WITNESS) {
        zeno_phase1_wasm::replay_admitted(&witness)
    } else if witness.starts_with(zeno_phase1_wasm::TRANSITION_WITNESS)
        || witness.starts_with(zeno_phase1_wasm::SPARSE_WITNESS)
    {
        zeno_phase1_wasm::replay_transition(&witness)
    } else {
        zeno_phase1_wasm::replay(&witness)
    }
    .expect("Wasm replay");
    sp1_zkvm::io::commit_slice(&public);
}
