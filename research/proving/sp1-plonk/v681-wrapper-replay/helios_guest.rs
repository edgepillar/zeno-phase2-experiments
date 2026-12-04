#![no_main]
sp1_zkvm::entrypoint!(main);

mod helios_inner;

fn main() {
    let policy = sp1_zkvm::io::read_vec();
    let proof = sp1_zkvm::io::read_vec();
    let frame = sp1_zkvm::io::read_vec();
    let policy_hash = helios_inner::verify_helios_update(&proof, &frame, &policy)
        .expect("Authenticate the Helios update and its registered policy");
    sp1_zkvm::io::commit_slice(helios_inner::RECEIPT_TAG);
    sp1_zkvm::io::commit_slice(&policy_hash);
    sp1_zkvm::io::commit_slice(&frame);
}
