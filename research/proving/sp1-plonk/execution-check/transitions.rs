use sha2::{Digest, Sha256};
use sp1_core_executor::{MinimalExecutorEnum, Program};
use sp1_primitives::Elf;
use std::{collections::BTreeSet, env, fs, path::Path, path::PathBuf, sync::Arc};

const ELF_SHA256: &str = "1df75c502358f04309fa002df6890b87233d2aa3266e8582fe6190fa32307ba5";

fn read_fixture(dir: &Path, name: &str, extension: &str, size: &str, hash: &str) -> Vec<u8> {
    let path = dir.join(format!("{name}.{extension}"));
    let limit = size.parse::<u64>().expect("fixture size");
    assert!((1..=1 << 20).contains(&limit), "{name}.{extension} size bound");
    let metadata = fs::symlink_metadata(&path).expect("regular fixture metadata");
    assert!(metadata.is_file(), "{name}.{extension} regular file");
    assert_eq!(limit, metadata.len(), "{name}.{extension} size");
    let bytes = fs::read(path).expect("read transition fixture");
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)), hash, "{name}.{extension} SHA-256");
    bytes
}

#[test]
#[ignore = "requires the Linux-rebuilt ELF and the native transition corpus"]
fn transition_outcomes_match_go() {
    let dir = PathBuf::from(env::var_os("ZENO_TRANSITION_OUTPUT").expect("corpus directory"));
    let program = load_guest();
    let manifest = fs::read_to_string(dir.join("cases.tsv")).expect("read corpus manifest");
    let mut seen = BTreeSet::new();

    for line in manifest.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        let [name, witness_size, witness_hash, public_size, public_hash] = fields.as_slice() else {
            panic!("invalid corpus manifest record");
        };
        assert!(!name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
        assert!(seen.insert(*name), "duplicate transition {name}");
        let witness = read_fixture(&dir, name, "witness", witness_size, witness_hash);
        let public = read_fixture(&dir, name, "public", public_size, public_hash);
        println!("R2_GUEST_START case={name}");
        let (clock, actual) = execute(&program, &witness, name);
        assert_eq!(format!("{:x}", Sha256::digest(&actual)), *public_hash, "{name} SHA-256");
        assert!(actual == public, "{name} public bytes");
        println!(
            "R2_GUEST_MATCH case={name} witness_bytes={witness_size} public_bytes={public_size} guest_clock={clock} witness_sha256={witness_hash} public_sha256={public_hash}"
        );
    }
    assert_eq!(seen.len(), 74, "call, deposit and metering cases");
}

fn load_guest() -> Arc<Program> {
    let elf = fs::read(env::var_os("ZENO_TRANSITION_ELF").expect("guest path")).expect("read ELF");
    assert_eq!(elf.len(), 8_517_544);
    assert_eq!(format!("{:x}", Sha256::digest(&elf)), ELF_SHA256);
    Arc::new(Program::from(&Elf::from(elf)).expect("load authenticated guest"))
}

fn execute(program: &Arc<Program>, witness: &[u8], name: &str) -> (u64, Vec<u8>) {
    let mut executor =
        MinimalExecutorEnum::new_with_limit(program.clone(), false, None, Some(256 << 20));
    executor.with_input(witness);
    while executor.execute_chunk().is_some() {}
    assert_eq!(executor.exit_code(), 0, "{name} guest exit");
    (executor.global_clk(), executor.into_public_values_stream())
}

#[test]
#[ignore = "requires the Linux-rebuilt ELF and the Go lifecycle seed bundle"]
fn deployment_lifecycle_matches_go() {
    compare_batch_claims(&[
        "lifecycle-full",
        "lifecycle-staging",
        "lifecycle-resume",
        "consumed-deployment-full",
        "consumed-deployment-staging",
        "consumed-deployment-resume",
    ], "R2_LIFECYCLE");
}

#[test]
#[ignore = "requires the Linux-rebuilt ELF and independently produced deployment partitions"]
fn deployment_partitions_match_go() {
    compare_batch_claims(&[
        "compiler-12", "compiler-13", "compiler-14",
        "bounded-12", "bounded-13", "bounded-14",
    ], "R2_PARTITION");
}

#[test]
#[ignore = "requires the rebuilt Linux guest and source-size deployment claims"]
fn deployment_sizes_match_go() {
    compare_batch_claims(&["deploy-15kib", "deploy-128kib", "deploy-256kib"], "R2_DEPLOY_SIZE");
}

fn compare_batch_claims(expected: &[&str], marker: &str) {
    let dir = PathBuf::from(env::var_os("ZENO_TRANSITION_OUTPUT").expect("batch fixture directory"));
    let program = load_guest();
    let manifest = fs::read_to_string(dir.join("cases.tsv")).expect("batch fixture manifest");
    let mut rows = manifest.lines();
    for &case in expected {
        let row = rows.next().expect("missing batch input");
        let fields: Vec<_> = row.split('\t').collect();
        let [name, witness_size, witness_hash, public_size, public_hash] = fields.as_slice() else {
            panic!("invalid batch manifest record");
        };
        assert_eq!(*name, case);
        let witness = read_fixture(&dir, name, "witness", witness_size, witness_hash);
        let public = read_fixture(&dir, name, "public", public_size, public_hash);
        assert_eq!(public.len(), 540);
        println!("{marker}_START case={name}");
        let (clock, actual) = execute(&program, &witness, name);
        assert_eq!(format!("{:x}", Sha256::digest(&actual)), *public_hash, "{name} SHA-256");
        assert_eq!(actual, public, "{name} claim bytes");
        println!(
            "{marker}_MATCH case={name} witness_bytes={witness_size} public_bytes={public_size} guest_clock={clock} witness_sha256={witness_hash} public_sha256={public_hash}"
        );
    }
    assert!(rows.next().is_none(), "unexpected batch inputs");
}
