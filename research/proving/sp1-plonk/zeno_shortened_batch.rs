//! CPU PLONK example for the pinned SP1 v6.10.0 SDK workspace.

use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::Read,
    path::Path,
};

#[cfg(not(test))]
use std::{env, fs::OpenOptions, io::Write, path::PathBuf};

use anyhow::{Context, Result, bail, ensure};
#[cfg(not(test))]
use bincode::Options;
#[cfg(not(test))]
use sp1_primitives::io::sha256_hash;
#[cfg(not(test))]
use sp1_prover::worker::{ProofId, RawTaskRequest, RequesterId, TaskContext, cpu_worker_builder};
#[cfg(not(test))]
use sp1_prover_types::ArtifactClient;
#[cfg(not(test))]
use sp1_sdk::{
    HashableKey, ProveRequest, Prover, ProverClient, ProvingKey, SP1_CIRCUIT_VERSION, SP1Proof,
    SP1ProofWithPublicValues, SP1Stdin,
};

struct BoundPins {
    program_key: &'static str,
    witness_bytes: usize,
    witness_sha256: &'static str,
    public_sha256: &'static str,
}

pub(crate) struct GuestProfile {
    pub(crate) name: &'static str,
    elf_bytes: usize,
    elf_sha256: &'static str,
    bound: Option<BoundPins>,
}

const ARCHIVED: GuestProfile = GuestProfile {
    name: "archived",
    elf_bytes: 8_516_112,
    elf_sha256: "9391cba7cb5d0778c6997bfc0160f96869a8b76b58afb55677321de75d1bc6bc",
    bound: None,
};
const RELOCATABLE: GuestProfile = GuestProfile {
    name: "relocatable",
    elf_bytes: 8_515_584,
    elf_sha256: "270b6470afbe45f9b734ff047fa23b07465ddb521365f03616c6522a374f3ac0",
    bound: Some(BoundPins {
        program_key: "003e5c1214e1968e6d0e6e2010db18eb508f9704797a9e694eb9de097a960fa7",
        witness_bytes: 3_144,
        witness_sha256: "d5c4bcf5bfb35cc4edcb1276ebb44d6cbf15564bda75f933a4a468e603c3d94a",
        public_sha256: "1cf58a8f2138eb3a355e4196017c3de42202b3b8d4a1fe4be604aecdf2423108",
    }),
};

const LINUX_REBUILD: GuestProfile = GuestProfile {
    name: "linux-rebuild",
    elf_bytes: 8_517_544,
    elf_sha256: "1df75c502358f04309fa002df6890b87233d2aa3266e8582fe6190fa32307ba5",
    bound: Some(BoundPins {
        program_key: "00328e6c6e2ee28f00c0d738dea997989698495545ea906cd27d3f192e7bd1e6",
        witness_bytes: 3_144,
        witness_sha256: "6a95676b545d3c3c631119d0aa73c98f96fd31b002b41a6fdb28023bb9121a8d",
        public_sha256: "ff7ac5df342e19bb5fb0211c41d0b9e82c174c7707a7d48e7d0708f683b0df4e",
    }),
};

const SDK_COMMIT: &str = "d83ed91f96701209613720708f36ffce0e98ed33";
const CIRCUIT_VERSION: &str = "v6.1.0";
#[cfg(not(test))]
const MAX_BUNDLE_BYTES: usize = 64 << 20;
#[cfg(not(test))]
const MAX_RECEIPT_BYTES: usize = 1024;

#[cfg(not(test))]
const KEY_SHA256: &str = "5a093a2fcb46394f5cadfe55c44d4d572fad9cec7aeb38026b0278322ef07fac";
#[cfg(not(test))]
const RECURSION_ROOT: &str = "002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352";
#[cfg(not(test))]
const WRAPPED_PROOF_BYTES: usize = 964;

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        path.symlink_metadata()?.is_file(),
        "expected a regular input file"
    );
    let mut bytes = Vec::new();
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "input exceeds its byte limit");
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RunMode<'a> {
    CheckInputs,
    Plonk([&'a OsStr; 2]),
    Compress([&'a OsStr; 2]),
    VerifyCompressed {
        input: [&'a OsStr; 3],
    },
    WrapCompressed {
        input: [&'a OsStr; 3],
        outputs: [&'a OsStr; 2],
    },
}

pub(crate) struct RunArguments<'a> {
    pub(crate) inputs: [&'a OsStr; 4],
    pub(crate) mode: RunMode<'a>,
}

pub(crate) fn parse_arguments(args: &[OsString]) -> Result<RunArguments<'_>> {
    let (inputs, mode) = match args {
        [flag, elf, witness, public, key] if flag == "--check-inputs" => {
            ([elf, witness, public, key], RunMode::CheckInputs)
        }
        [flag, elf, witness, public, key, bundle, receipt] if flag == "--compressed" => (
            [elf, witness, public, key],
            RunMode::Compress([bundle, receipt]),
        ),
        [flag, elf, witness, public, key, bundle, receipt, digest]
            if flag == "--verify-compressed" =>
        {
            (
                [elf, witness, public, key],
                RunMode::VerifyCompressed {
                    input: [bundle, receipt, digest],
                },
            )
        }
        [
            flag,
            elf,
            witness,
            public,
            key,
            bundle,
            receipt,
            digest,
            proof_out,
            public_out,
        ] if flag == "--wrap-compressed" => (
            [elf, witness, public, key],
            RunMode::WrapCompressed {
                input: [bundle, receipt, digest],
                outputs: [proof_out, public_out],
            },
        ),
        [elf, witness, public, key, proof_out, public_out] => (
            [elf, witness, public, key],
            RunMode::Plonk([proof_out, public_out]),
        ),
        _ => bail!(
            "usage: zeno_shortened_batch [--check-inputs|--compressed|--verify-compressed|--wrap-compressed] ELF WITNESS_OR_SHA256 EXPECTED_PUBLIC PROGRAM_KEY [stage arguments]"
        ),
    };
    Ok(RunArguments {
        inputs: inputs.map(OsString::as_os_str),
        mode,
    })
}

pub(crate) fn select_profile(value: Option<&OsStr>) -> Result<&'static GuestProfile> {
    match value.unwrap_or_else(|| OsStr::new("archived")).to_str() {
        Some("archived") => Ok(&ARCHIVED),
        Some("relocatable") => Ok(&RELOCATABLE),
        Some("linux-rebuild") => Ok(&LINUX_REBUILD),
        _ => bail!("unknown Zeno guest profile"),
    }
}

pub(crate) struct PreparedFixture {
    pub(crate) elf: Vec<u8>,
    pub(crate) witness: Vec<u8>,
    pub(crate) public: Vec<u8>,
    pub(crate) program: Vec<u8>,
}

struct PreparedClaim {
    elf: Vec<u8>,
    public: Vec<u8>,
    program: Vec<u8>,
}

fn read_claim(
    profile: &GuestProfile,
    [elf, public, program]: [&OsStr; 3],
    hash: impl Fn(&[u8]) -> Vec<u8>,
) -> Result<PreparedClaim> {
    let elf = read_bounded(Path::new(elf), profile.elf_bytes)?;
    ensure!(
        elf.len() == profile.elf_bytes && hex::encode(hash(&elf)) == profile.elf_sha256,
        "guest ELF differs from the selected profile"
    );
    let public = read_bounded(Path::new(public), 636)?;
    let program = hex::decode(program.to_str().context("expected a program key in hex")?)?;
    ensure!(
        public.len() == 636
            && public.starts_with(b"zeno:settlement-claim:v1\0")
            && &public[103..135] == program.as_slice(),
        "prepared claim differs from the authorized program or fixture profile"
    );
    if let Some(pins) = &profile.bound {
        ensure!(
            hex::encode(&program) == pins.program_key
                && hex::encode(hash(&public)) == pins.public_sha256,
            "prepared claim differs from the pinned {} checkpoint",
            profile.name
        );
    }
    Ok(PreparedClaim {
        elf,
        public,
        program,
    })
}

pub(crate) fn read_fixture(
    profile: &GuestProfile,
    [elf, witness, public, program]: [&OsStr; 4],
    hash: impl Fn(&[u8]) -> Vec<u8>,
) -> Result<PreparedFixture> {
    let PreparedClaim {
        elf,
        public,
        program,
    } = read_claim(profile, [elf, public, program], &hash)?;
    let witness_limit = profile
        .bound
        .as_ref()
        .map_or(8_208, |pins| pins.witness_bytes);
    let witness = read_bounded(Path::new(witness), witness_limit)?;
    ensure!(
        witness.starts_with(b"zeno:admitted-batch-witness:v2\0")
            && witness.get(91..123) == Some(program.as_slice()),
        "prepared witness differs from the authorized program or fixture profile"
    );
    if let Some(pins) = &profile.bound {
        ensure!(
            witness.len() == pins.witness_bytes
                && hex::encode(hash(&witness)) == pins.witness_sha256,
            "prepared witness differs from the pinned {} checkpoint",
            profile.name
        );
    }
    Ok(PreparedFixture {
        elf,
        witness,
        public,
        program,
    })
}

#[cfg(not(test))]
fn open_output(path: &Path, scratch: &Path) -> Result<File> {
    let metadata = path.symlink_metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() == 0 && path.canonicalize()?.starts_with(scratch),
        "expected an empty registered output file in managed scratch"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.nlink() == 1,
            "output has multiple filesystem links"
        );
    }
    Ok(OpenOptions::new().write(true).open(path)?)
}

pub(crate) fn compressed_receipt(
    profile: &GuestProfile,
    witness_sha256: &str,
    public: &[u8],
    program: &[u8],
    bundle: &[u8],
    hash: impl Fn(&[u8]) -> Vec<u8>,
) -> String {
    format!(
        concat!(
            "zeno-sp1-compressed-v1\n",
            "sdk_commit={}\ncircuit={}\nprofile={}\n",
            "elf_sha256={}\nwitness_sha256={}\npublic_sha256={}\nprogram_key={}\n",
            "bundle_bytes={}\nbundle_sha256={}\n",
        ),
        SDK_COMMIT,
        CIRCUIT_VERSION,
        profile.name,
        profile.elf_sha256,
        witness_sha256,
        hex::encode(hash(public)),
        hex::encode(program),
        bundle.len(),
        hex::encode(hash(bundle)),
    )
}

#[cfg(not(test))]
fn check_release() -> Result<()> {
    ensure!(
        SP1_CIRCUIT_VERSION == CIRCUIT_VERSION,
        "expected the v6.1.0 circuit version"
    );
    ensure!(
        env::var("SP1_CIRCUIT_MODE").as_deref().unwrap_or("release") == "release"
            && env::var_os("SP1_DUMP").is_none(),
        "expected release circuit mode and no debug dump"
    );
    Ok(())
}

#[cfg(not(test))]
fn check_circuits() -> Result<()> {
    let circuits = PathBuf::from(
        env::var_os("SP1_PLONK_CIRCUIT_PATH").context("supply the verified PLONK circuit base")?,
    )
    .join(SP1_CIRCUIT_VERSION);
    ensure!(
        circuits
            .join(".complete")
            .symlink_metadata()
            .context("stage the verified PLONK release artifacts before starting the SDK")?
            .is_file(),
        "expected a completed release circuit installation"
    );
    let key = read_bounded(&circuits.join("plonk_vk.bin"), 34_368)?;
    ensure!(
        key.len() == 34_368 && hex::encode(sha256_hash(&key)) == KEY_SHA256,
        "release verification key differs"
    );

    Ok(())
}

#[cfg(not(test))]
fn output_files([first, second]: [&OsStr; 2]) -> Result<[File; 2]> {
    let scratch =
        PathBuf::from(env::var_os("SPV_TASK_SCRATCH").context("supply managed task scratch")?)
            .canonicalize()?;
    ensure!(
        env::temp_dir().canonicalize()?.starts_with(&scratch),
        "set the prover temporary directory inside managed scratch"
    );
    let [first, second] = [Path::new(first), Path::new(second)];
    ensure!(
        first.canonicalize()? != second.canonicalize()?,
        "output paths must differ"
    );
    Ok([
        open_output(first, &scratch)?,
        open_output(second, &scratch)?,
    ])
}

#[cfg(not(test))]
fn check_program_key(verifying_key: &sp1_sdk::SP1VerifyingKey, expected: &[u8]) -> Result<()> {
    ensure!(
        verifying_key.bytes32() == format!("0x{}", hex::encode(expected)),
        "setup program key differs"
    );
    Ok(())
}

#[cfg(not(test))]
fn verify_compressed(
    verifier: &impl Prover,
    key: &sp1_sdk::SP1VerifyingKey,
    bundle: &SP1ProofWithPublicValues,
    expected: &[u8],
) -> Result<()> {
    ensure!(
        matches!(&bundle.proof, SP1Proof::Compressed(_))
            && bundle.tee_proof.is_none()
            && bundle.sp1_version == CIRCUIT_VERSION
            && bundle.public_values.as_slice() == expected,
        "expected a compressed proof for the prepared release claim"
    );
    verifier.verify(bundle, key, None)?;
    Ok(())
}

#[cfg(not(test))]
fn bundle_encoding() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_BUNDLE_BYTES as u64)
}

#[cfg(not(test))]
fn load_compressed(
    [bundle, receipt, receipt_sha256]: [&OsStr; 3],
    profile: &GuestProfile,
    witness_sha256: &OsStr,
    claim: &PreparedClaim,
) -> Result<SP1ProofWithPublicValues> {
    let witness_sha256 = witness_sha256
        .to_str()
        .context("expected witness SHA-256 in hex")?;
    let digest = hex::decode(witness_sha256)?;
    ensure!(
        digest.len() == 32 && hex::encode(digest) == witness_sha256,
        "expected a lowercase witness SHA-256"
    );
    if let Some(pins) = &profile.bound {
        ensure!(
            witness_sha256 == pins.witness_sha256,
            "expected the pinned witness SHA-256"
        );
    }
    let receipt = read_bounded(Path::new(receipt), MAX_RECEIPT_BYTES)?;
    ensure!(
        receipt_sha256.to_str() == Some(hex::encode(sha256_hash(&receipt)).as_str()),
        "compressed handoff receipt differs from its independently supplied SHA-256"
    );
    let bundle = read_bounded(Path::new(bundle), MAX_BUNDLE_BYTES)?;
    let expected_receipt = compressed_receipt(
        profile,
        witness_sha256,
        &claim.public,
        &claim.program,
        &bundle,
        sha256_hash,
    );
    ensure!(
        receipt == expected_receipt.as_bytes(),
        "compressed handoff receipt does not match the fixture and bundle"
    );
    let mut input = std::io::Cursor::new(&bundle);
    let proof = bundle_encoding().deserialize_from(&mut input)?;
    ensure!(
        input.position() == bundle.len() as u64,
        "unexpected trailing bytes in the compressed bundle"
    );
    Ok(proof)
}

#[cfg(not(test))]
async fn wrap_compressed(bundle: SP1ProofWithPublicValues) -> Result<SP1ProofWithPublicValues> {
    let SP1Proof::Compressed(compressed) = bundle.proof else {
        bail!("expected a verified compressed proof");
    };
    let worker = cpu_worker_builder().build().await?;
    let artifacts = worker.artifact_client();
    let engine = worker.prover_engine();
    let compressed_artifact = artifacts.create_artifact()?;
    let wrap_artifact = artifacts.create_artifact()?;
    let plonk_artifact = artifacts.create_artifact()?;
    let context = TaskContext {
        proof_id: ProofId::new("zeno-checkpoint-tail"),
        parent_id: None,
        parent_context: None,
        requester_id: RequesterId::new("zeno-local-runner"),
    };
    artifacts.upload(&compressed_artifact, *compressed).await?;
    engine
        .run_shrink_wrap(RawTaskRequest {
            inputs: vec![compressed_artifact],
            outputs: vec![wrap_artifact.clone()],
            context: context.clone(),
        })
        .await?;
    engine
        .run_plonk(RawTaskRequest {
            inputs: vec![wrap_artifact],
            outputs: vec![plonk_artifact.clone()],
            context,
        })
        .await?;
    let plonk = artifacts.download(&plonk_artifact).await?;
    Ok(SP1ProofWithPublicValues::new(
        SP1Proof::Plonk(plonk),
        bundle.public_values,
        bundle.sp1_version,
    ))
}

#[cfg(not(test))]
fn write_plonk(
    proof: SP1ProofWithPublicValues,
    expected: &[u8],
    verifier: &impl Prover,
    verifying_key: &sp1_sdk::SP1VerifyingKey,
    [mut proof_file, mut public_file]: [File; 2],
) -> Result<()> {
    ensure!(
        proof.public_values.as_slice() == expected,
        "guest public values differ from the prepared claim"
    );
    let SP1Proof::Plonk(plonk) = &proof.proof else {
        bail!("expected a PLONK proof");
    };
    ensure!(
        plonk.public_inputs[1] == proof.public_values.hash_bn254().to_string(),
        "proof public-values digest differs from the prepared SHA-256 profile"
    );
    verifier.verify(&proof, verifying_key, None)?;
    let wrapped = proof.bytes();
    let recursion_root = hex::decode(RECURSION_ROOT)?;
    ensure!(
        wrapped.len() == WRAPPED_PROOF_BYTES
            && wrapped[..4] == [0x5a, 0x09, 0x3a, 0x2f]
            && wrapped[4..36] == [0; 32]
            && &wrapped[36..68] == recursion_root.as_slice(),
        "proof envelope differs from the pinned release profile"
    );
    public_file.write_all(proof.public_values.as_slice())?;
    proof_file.write_all(&wrapped)?;
    println!(
        "verified shortened batch proof with claim SHA-256 {} and proof SHA-256 {}",
        hex::encode(sha256_hash(expected)),
        hex::encode(sha256_hash(&wrapped))
    );
    Ok(())
}

#[cfg(not(test))]
#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let run = parse_arguments(&args)?;
    let selected = env::var_os("ZENO_GUEST_PROFILE");
    let profile = select_profile(selected.as_deref())?;
    match run.mode {
        RunMode::CheckInputs => {
            read_fixture(profile, run.inputs, sha256_hash)?;
            println!(
                "prepared fixture inputs match guest profile {}",
                profile.name
            );
        }
        RunMode::Plonk(outputs) => {
            let fixture = read_fixture(profile, run.inputs, sha256_hash)?;
            check_release()?;
            check_circuits()?;
            let files = output_files(outputs)?;
            let prover = ProverClient::builder().cpu().build().await;
            let key = prover.setup(fixture.elf.into()).await?;
            check_program_key(key.verifying_key(), &fixture.program)?;
            let mut stdin = SP1Stdin::new();
            stdin.write_vec(fixture.witness);
            let proof = prover.prove(&key, stdin).plonk().await?;
            write_plonk(proof, &fixture.public, &prover, key.verifying_key(), files)?;
        }
        RunMode::Compress(outputs) => {
            check_release()?;
            let fixture = read_fixture(profile, run.inputs, sha256_hash)?;
            let witness_sha256 = hex::encode(sha256_hash(&fixture.witness));
            let [mut bundle_file, mut receipt_file] = output_files(outputs)?;
            let prover = ProverClient::builder().cpu().build().await;
            let key = prover.setup(fixture.elf.into()).await?;
            check_program_key(key.verifying_key(), &fixture.program)?;
            let mut stdin = SP1Stdin::new();
            stdin.write_vec(fixture.witness);
            let proof = prover.prove(&key, stdin).compressed().await?;
            verify_compressed(&prover, key.verifying_key(), &proof, &fixture.public)?;
            let bundle = bundle_encoding().serialize(&proof)?;
            let receipt = compressed_receipt(
                profile,
                &witness_sha256,
                &fixture.public,
                &fixture.program,
                &bundle,
                sha256_hash,
            );
            bundle_file.write_all(&bundle)?;
            receipt_file.write_all(receipt.as_bytes())?;
            println!(
                "verified compressed handoff receipt SHA-256 {}",
                hex::encode(sha256_hash(receipt.as_bytes()))
            );
        }
        RunMode::VerifyCompressed { input } | RunMode::WrapCompressed { input, .. } => {
            check_release()?;
            let [elf, witness_sha256, public, program] = run.inputs;
            let claim = read_claim(profile, [elf, public, program], sha256_hash)?;
            let bundle = load_compressed(input, profile, witness_sha256, &claim)?;
            let verifier = ProverClient::builder().light().build().await;
            let key = verifier.setup(claim.elf.into()).await?;
            check_program_key(key.verifying_key(), &claim.program)?;
            verify_compressed(&verifier, key.verifying_key(), &bundle, &claim.public)?;
            if let RunMode::WrapCompressed { outputs, .. } = run.mode {
                check_circuits()?;
                let files = output_files(outputs)?;
                let proof = wrap_compressed(bundle).await?;
                write_plonk(proof, &claim.public, &verifier, key.verifying_key(), files)?;
            } else {
                println!("verified compressed checkpoint proof");
            }
        }
    }
    Ok(())
}
