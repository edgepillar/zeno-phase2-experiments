#[path = "r7_modules/r7_split_proof.rs"]
mod r7_split_proof;

use alloy_primitives::hex;
use anyhow::{bail, ensure, Context, Result};
use sp1_sdk::{
    HashableKey, ProveRequest, Prover, ProverClient, ProvingKey, SP1Proof, SP1ProofWithPublicValues, SP1PublicValues,
    SP1Stdin, SP1VerifyingKey, SP1_CIRCUIT_VERSION,
};
use std::{
    env,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

const CIRCUIT_VERSION: &str = "v6.1.0";
const WRAP_KEY_SHA256: &str = "5a093a2fcb46394f5cadfe55c44d4d572fad9cec7aeb38026b0278322ef07fac";
const RECURSION_ROOT: &str = "002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352";
const WRAPPED_PROOF_BYTES: usize = 964;

struct Fixture {
    elf: Vec<u8>,
    stdin_bytes: Vec<u8>,
    program_key: [u8; 32],
    public_values: Vec<u8>,
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(SP1PublicValues::from(bytes).hash())
}

fn read_pinned(path: &Path, max_bytes: usize, expected_sha256: &str) -> Result<Vec<u8>> {
    let metadata = path.symlink_metadata()?;
    ensure!(metadata.is_file() && metadata.len() <= max_bytes as u64, "Invalid input type or size");
    let mut bytes = Vec::new();
    File::open(path)?.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max_bytes && digest(&bytes) == expected_sha256, "Pinned input digest differs");
    Ok(bytes)
}

fn select_fixture(label: &str, directory: &Path) -> Result<Fixture> {
    let (fixture, mode) = label.split_once('/').context("Select a pinned Gloas fixture label")?;
    let (cbor, byte_limit, input_hash) = match fixture {
        "current" => ("gloas_current.cbor", 114_766, "eb94cee1512b488d759a3ed6a23a7a18e7903eb010ce73d0d1ac1bf90713417e"),
        "transition" => ("gloas_transition.cbor", 170_810, "e620bde3689195d8e759e8c99ca37d9ac44950bb9a1177ffccdf22310b99e4bb"),
        _ => bail!("Unknown Gloas fixture"),
    };
    let (guest, elf_hash, expected_key) = match mode {
        "light-client" => (
            "light_client.elf",
            "ed3463944c29ba10904a97e4eaffe682e90646d59e860b70cbb600595012403b",
            "000537b51a9f4e2602eb5fe773346f9070f4a30857cf9ca53a6c35f108549b7b",
        ),
        "execution-header" => (
            "execution_header.elf",
            "32c277bcd26649310670c922b4a650c3faa4158b233f67411cbbcdf5785b4c00",
            "00c850a21ca18f18c89cfa44fae3f148e306efa0ee16837614624081c6abcc93",
        ),
        _ => bail!("Unknown source-bound Helios guest mode"),
    };

    let frozen_rows = include_str!("helios-frames.txt");
    let mut columns = frozen_rows.lines().find_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        (fields.next() == Some(label)).then_some(fields)
    }).context("Missing pinned fixture row")?;
    let policy = hex::decode(columns.next().context("Missing fixture policy")?)?;
    let journal_hash = columns.next().context("Missing fixture journal digest")?;
    let public_values = hex::decode(columns.next().context("Missing fixture public values")?)?;
    ensure!(columns.next().is_none() && policy.len() == 254, "Invalid frozen fixture row");
    let mut program_key = [0; 32];
    hex::decode_to_slice(expected_key, &mut program_key)?;
    ensure!(&policy[5..37] == program_key.as_slice(), "Pinned program key differs from the fixture policy");
    ensure!(digest(&public_values) == journal_hash, "Pinned journal digest differs");
    Ok(Fixture {
        elf: read_pinned(&directory.join(guest), 16 << 20, elf_hash)?,
        stdin_bytes: read_pinned(&directory.join(cbor), byte_limit, input_hash)?,
        program_key,
        public_values,
    })
}

fn check_circuits() -> Result<()> {
    ensure!(SP1_CIRCUIT_VERSION == CIRCUIT_VERSION, "Unexpected SP1 circuit profile");
    ensure!(
        env::var("SP1_CIRCUIT_MODE").as_deref().unwrap_or("release") == "release"
            && env::var_os("SP1_DUMP").is_none(),
        "Use the release circuit profile without debug dumps",
    );
    let base = env::var_os("SP1_PLONK_CIRCUIT_PATH").context("Supply the staged PLONK circuit root")?;
    let installed = PathBuf::from(base).join(CIRCUIT_VERSION);
    ensure!(
        installed.join(".complete").symlink_metadata()?.is_file(),
        "The PLONK circuit installation must be complete",
    );
    read_pinned(&installed.join("plonk_vk.bin"), 34_368, WRAP_KEY_SHA256)?;
    Ok(())
}

fn checked_output(output: &Path) -> Result<PathBuf> {
    let scratch = PathBuf::from(env::var_os("SPV_TASK_SCRATCH").context("Supply owned task scratch")?).canonicalize()?;
    ensure!(env::temp_dir().canonicalize()?.starts_with(&scratch), "Use temporary storage inside the owned scratch");
    let directory = output.parent().context("Supply an output path in the owned scratch")?.canonicalize()?;
    ensure!(directory.starts_with(&scratch), "Use a proof output path inside the owned scratch");
    let output = directory.join(output.file_name().context("Supply a proof filename")?);
    match output.symlink_metadata() {
        Ok(_) => bail!("The proof output already exists"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(output),
        Err(error) => Err(error.into()),
    }
}

#[derive(Clone, Copy)]
enum RunMode<'a> {
    CheckInputs,
    Plonk(&'a Path),
    Compress(&'a Path),
    VerifyCompressed(&'a Path, &'a std::ffi::OsStr),
    WrapCompressed(&'a Path, &'a std::ffi::OsStr, &'a Path),
}

fn write_proof(path: PathBuf, proof: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(proof)?;
    file.sync_all()?;
    Ok(())
}

fn write_plonk(
    label: &str,
    proof: SP1ProofWithPublicValues,
    expected_public_values: &[u8],
    verifier: &impl Prover,
    key: &SP1VerifyingKey,
    output: PathBuf,
) -> Result<()> {
    ensure!(proof.public_values.as_slice() == expected_public_values, "Guest journal differs from pinned public values");
    let SP1Proof::Plonk(plonk) = &proof.proof else {
        bail!("Expected a PLONK proof");
    };
    ensure!(plonk.public_inputs[1] == proof.public_values.hash_bn254().to_string(), "Expected the SHA-256 public-values profile");
    verifier.verify(&proof, key, None)?;

    let wrapped = proof.bytes();
    ensure!(
        wrapped.len() == WRAPPED_PROOF_BYTES
            && wrapped[..4] == [0x5a, 0x09, 0x3a, 0x2f]
            && wrapped[4..36] == [0; 32]
            && hex::encode(&wrapped[36..68]) == RECURSION_ROOT,
        "Proof envelope differs from the pinned wrapper profile",
    );
    write_proof(output, &wrapped)?;
    println!("R7_WRAPPED_PROOF fixture={label} proof_sha256={} bytes={}", digest(&wrapped), wrapped.len());
    Ok(())
}

fn check_program_key(key: &SP1VerifyingKey, expected: [u8; 32]) -> Result<()> {
    ensure!(key.bytes32_raw() == expected, "Derived program key differs from the source-bound fixture");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let (label, input, mode) = match args.as_slice() {
        [check, label, input] if check == "--check-inputs" => (label, input, RunMode::CheckInputs),
        [compress, label, input, bundle] if compress == "--compressed" =>
            (label, input, RunMode::Compress(Path::new(bundle))),
        [verify, label, input, bundle, sha256] if verify == "--verify-compressed" =>
            (label, input, RunMode::VerifyCompressed(Path::new(bundle), sha256)),
        [wrap, label, input, bundle, sha256, output] if wrap == "--wrap-compressed" =>
            (label, input, RunMode::WrapCompressed(Path::new(bundle), sha256, Path::new(output))),
        [label, input, proof] => (label, input, RunMode::Plonk(Path::new(proof))),
        _ => bail!("usage: r7_prove_fixture [--check-inputs|--compressed|--verify-compressed|--wrap-compressed] LABEL INPUT_DIRECTORY [STAGE_INPUTS_OR_OUTPUT]"),
    };
    let label = label.to_str().context("Fixture labels must be UTF-8")?;
    let fixture = select_fixture(label, Path::new(input))?;
    println!(
        "R7_INPUTS_CHECKED fixture={label} program_vkey={} frame_sha256={}",
        hex::encode(fixture.program_key),
        digest(&fixture.public_values),
    );
    if matches!(mode, RunMode::CheckInputs) {
        return Ok(());
    }
    ensure!(
        SP1_CIRCUIT_VERSION == CIRCUIT_VERSION
            && env::var("SP1_CIRCUIT_MODE").as_deref().unwrap_or("release") == "release"
            && env::var_os("SP1_DUMP").is_none(),
        "Use the pinned release circuit profile without debug dumps",
    );

    match mode {
        RunMode::Plonk(path) => {
            check_circuits()?;
            let output = checked_output(path)?;
            let client = ProverClient::builder().cpu().build().await;
            let key = client.setup(fixture.elf.into()).await?;
            check_program_key(key.verifying_key(), fixture.program_key)?;
            let mut stdin = SP1Stdin::new();
            stdin.write_slice(&fixture.stdin_bytes);
            let proof = client.prove(&key, stdin).plonk().await?;
            write_plonk(label, proof, &fixture.public_values, &client, key.verifying_key(), output)
        }
        RunMode::Compress(path) => {
            let output = checked_output(path)?;
            let client = ProverClient::builder().cpu().build().await;
            let key = client.setup(fixture.elf.into()).await?;
            check_program_key(key.verifying_key(), fixture.program_key)?;
            let mut stdin = SP1Stdin::new();
            stdin.write_slice(&fixture.stdin_bytes);
            let proof = client.prove(&key, stdin).compressed().await?;
            r7_split_proof::verify(&proof, &fixture.public_values, &client, key.verifying_key())?;
            let bundle = r7_split_proof::encode(&proof)?;
            write_proof(output, &bundle)?;
            println!("R7_COMPRESSED_PROOF fixture={label} bundle_sha256={} bytes={}", digest(&bundle), bundle.len());
            Ok(())
        }
        RunMode::VerifyCompressed(path, expected) | RunMode::WrapCompressed(path, expected, _) => {
            let digest = expected.to_str().context("Supply the producer's bundle SHA-256")?;
            let proof = r7_split_proof::read(path, digest)?;
            let verifier = ProverClient::builder().light().build().await;
            let key = verifier.setup(fixture.elf.into()).await?;
            check_program_key(key.verifying_key(), fixture.program_key)?;
            r7_split_proof::verify(&proof, &fixture.public_values, &verifier, key.verifying_key())?;
            println!("R7_COMPRESSED_VERIFIED fixture={label} bundle_sha256={digest}");
            if let RunMode::WrapCompressed(_, _, path) = mode {
                check_circuits()?;
                let output = checked_output(path)?;
                let wrapped = r7_split_proof::wrap(proof).await?;
                write_plonk(label, wrapped, &fixture.public_values, &verifier, key.verifying_key(), output)?;
            }
            Ok(())
        }
        RunMode::CheckInputs => unreachable!("check-inputs returns above"),
    }
}
