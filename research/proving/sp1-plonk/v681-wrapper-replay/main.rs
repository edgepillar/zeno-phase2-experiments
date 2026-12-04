use std::{env, fs, path::PathBuf, sync::Arc};

use sha2::{Digest, Sha256};
use sp1_core_executor::{MinimalExecutorEnum, Program};
use sp1_primitives::Elf;
use sp1_verifier::{PLONK_VK_BYTES, PlonkVerifier};

mod helios_inner;
mod helios_replay;

fn main() {
    let mut arguments = env::args_os().skip(1);
    let first = arguments.next().expect("Pinned proof input directory or --helios");
    if first == "--helios" {
        let label = arguments.next().expect("Pinned Helios fixture label");
        let proof = PathBuf::from(arguments.next().expect("Wrapped Helios proof path"));
        let guest = PathBuf::from(arguments.next().expect("Qualified Helios verifier guest ELF"));
        assert!(arguments.next().is_none(), "Unexpected replay argument");
        helios_replay::run(label.to_str().expect("UTF-8 fixture label"), &proof, &guest);
        return;
    }

    let input = PathBuf::from(first);
    let guest = PathBuf::from(arguments.next().expect("SP1 v6.8.1 verifier guest"));
    let proof: [u8; 964] = fs::read(input.join("wrapped-proof.bin"))
        .expect("Read published proof").try_into().expect("Published proof width");
    let values: [u8; 32] = fs::read(input.join("public-values.bin"))
        .expect("Read published public values").try_into().expect("Published public values width");
    let program = fs::read_to_string(input.join("program-key.txt")).expect("Read published program key");
    let key = fs::read(input.join("v681-plonk-vk.bin")).expect("Read SP1 v6.8.1 key");
    assert_eq!(key, *PLONK_VK_BYTES);
    assert_eq!(&proof[..4], &Sha256::digest(&key)[..4]);

    PlonkVerifier::verify(&proof, &values, &program, &key).expect("Published proof passes the v6.8.1 wrapper");
    let program_word: [u8; 32] = hex::decode(program.strip_prefix("0x").expect("Program key format"))
        .expect("Decode program key").try_into().expect("Program key width");
    let statement = helios_inner::verify_sha256_wrapper(&proof, &values, program_word)
        .expect("Published proof passes the explicit SHA-256 statement");
    let word_digest = hex::encode(Sha256::digest(statement.concat()));
    assert_eq!(word_digest, "336306f515950be167a7fd68834dc76057d783b5e629de7991e628a500ed172d");

    let guest_elf = fs::read(guest).expect("Read verifier guest ELF");
    let encoded_program = bincode::serialize(&program).expect("Serialize the program key");
    let (clock, public_values) = execute_guest(guest_elf, &[&proof, &values, &encoded_program]);
    assert!(public_values.is_empty());
    println!("R7_WRAPPER_V681_PASS words_sha256={word_digest} verifier_guest_exit=0 clock_units={clock}");
}

fn execute_guest(elf_bytes: Vec<u8>, inputs: &[&[u8]]) -> (u64, Vec<u8>) {
    const MAX_CLOCK_UNITS: u64 = 100_000_000;
    let elf = Elf::from(elf_bytes);
    let program = Arc::new(Program::from(&elf).expect("Decode verifier guest ELF"));
    let mut executor = MinimalExecutorEnum::new(program, false, None);
    for input in inputs {
        executor.with_input(input);
    }
    while executor.execute_chunk().is_some() {
        assert!(executor.global_clk() <= MAX_CLOCK_UNITS, "Verifier guest clock limit");
    }
    let clock = executor.global_clk();
    assert!(clock <= MAX_CLOCK_UNITS, "Verifier guest clock limit");
    assert_eq!(executor.exit_code(), 0, "Verifier guest must exit successfully");
    (clock, executor.into_public_values_stream())
}
