use std::{env, fs, path::PathBuf, sync::Arc};

use sha2::{Digest, Sha256};
use sp1_core_executor::{MinimalExecutorEnum, Program};
use sp1_primitives::Elf;
use sp1_verifier::{PLONK_VK_BYTES, PlonkVerifier};

mod helios_inner;

fn main() {
    let mut arguments = env::args_os().skip(1);
    let input = PathBuf::from(arguments.next().expect("Pinned proof input directory"));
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

    let elf = Elf::from(fs::read(guest).expect("Read verifier guest ELF"));
    let program_elf = Arc::new(Program::from(&elf).expect("Decode verifier guest ELF"));
    let mut executor = MinimalExecutorEnum::new(program_elf, false, None);
    executor.with_input(&proof);
    executor.with_input(&values);
    executor.with_input(&bincode::serialize(&program).expect("Serialize the program key"));
    while executor.execute_chunk().is_some() {}
    assert_eq!(executor.exit_code(), 0);
    let clock = executor.global_clk();
    assert!(executor.into_public_values_stream().is_empty());
    println!("R7_WRAPPER_V681_PASS words_sha256={word_digest} verifier_guest_exit=0 clock_units={clock}");
}
