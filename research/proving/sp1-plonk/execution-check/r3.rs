use sha2::{Digest, Sha256};
use sp1_core_executor::{MinimalExecutorEnum, Program};
use sp1_primitives::Elf;
use std::{env, fs, path::PathBuf, sync::Arc};

const FIXTURES: &str = include_str!("../../r3-smt-bench/paired-sp1-inputs.tsv");

#[test]
#[ignore = "requires the source-built R3 benchmark ELF and the three pinned inputs"]
fn paired_smt_guest_matches_pinned_public_values() {
    let elf = fs::read(env::var_os("ZENO_R3_ELF").expect("R3 guest ELF")).expect("read guest");
    let digest = env::var("ZENO_R3_ELF_SHA256").expect("R3 guest SHA-256");
    assert_eq!(format!("{:x}", Sha256::digest(&elf)), digest);
    let program = Arc::new(Program::from(&Elf::from(elf)).expect("load paired SMT guest"));
    let input_dir = PathBuf::from(env::var_os("ZENO_R3_INPUT_DIR").expect("R3 fixture directory"));
    let mut fixtures = FIXTURES.lines();

    for (profile, mode) in [("V1/phase3", 1), ("ZMP1/phase3", 0), ("ZMV1/phase3", 0)] {
        let fields: Vec<_> = fixtures.next().expect("pinned fixture").split('\t').collect();
        let [name, size, sha256, expected] = fields.as_slice() else {
            panic!("invalid pinned fixture record");
        };
        assert_eq!(*name, profile);
        let witness = fs::read(input_dir.join(format!("{}.input", profile.replace('/', "-"))))
            .expect("read paired SMT input");
        assert_eq!(witness.len(), size.parse::<usize>().expect("pinned size"));
        assert_eq!(format!("{:x}", Sha256::digest(&witness)), *sha256);

        let mut packet = Vec::with_capacity(witness.len() + 1);
        packet.push(mode);
        packet.extend_from_slice(&witness);
        let mut executor =
            MinimalExecutorEnum::new_with_limit(program.clone(), false, None, Some(256 << 20));
        executor.with_input(&packet);
        while executor.execute_chunk().is_some() {}
        assert_eq!(executor.exit_code(), 0, "{profile} guest exit");
        let clock = executor.global_clk();
        assert!(clock > 0, "{profile} guest clock");
        let public = executor.into_public_values_stream();
        assert_eq!(public.len(), 32, "{profile} public value size");
        let actual: String = public.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(actual, *expected, "{profile} public values");
        println!(
            "R3_SP1_PASS profile={profile} input_bytes={size} guest_clock={clock} public={actual}"
        );
    }
    assert!(fixtures.next().is_none(), "unexpected pinned fixture");
}
