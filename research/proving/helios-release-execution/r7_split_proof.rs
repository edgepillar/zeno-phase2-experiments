use alloy_primitives::hex;
use anyhow::{bail, ensure, Result};
use bincode::Options;
use sp1_prover::worker::{cpu_worker_builder, ProofId, RawTaskRequest, RequesterId, TaskContext};
use sp1_prover_types::ArtifactClient;
use sp1_sdk::{Prover, SP1Proof, SP1ProofWithPublicValues, SP1VerifyingKey};
use std::path::Path;

const MAX_BUNDLE_BYTES: usize = 64 << 20;

fn encoding() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_BUNDLE_BYTES as u64)
        .reject_trailing_bytes()
}

pub fn encode(proof: &SP1ProofWithPublicValues) -> Result<Vec<u8>> {
    let bundle = encoding().serialize(proof)?;
    ensure!(bundle.len() <= MAX_BUNDLE_BYTES, "Compressed proof bundle exceeds its limits");
    Ok(bundle)
}

fn decode(bytes: &[u8]) -> Result<SP1ProofWithPublicValues> {
    ensure!(bytes.len() <= MAX_BUNDLE_BYTES, "Compressed proof bundle exceeds its limits");
    Ok(encoding().deserialize(bytes)?)
}

pub fn read(path: &Path, expected: &str) -> Result<SP1ProofWithPublicValues> {
    ensure!(expected.len() == 64 && hex::encode(hex::decode(expected)?) == expected,
            "Supply a lowercase SHA-256 for the compressed proof");
    let bytes = super::read_pinned(path, MAX_BUNDLE_BYTES, expected)?;
    decode(&bytes)
}

fn check_metadata(proof: &SP1ProofWithPublicValues, expected: &[u8]) -> Result<()> {
    ensure!(
        matches!(&proof.proof, SP1Proof::Compressed(_))
            && proof.tee_proof.is_none()
            && proof.sp1_version == super::CIRCUIT_VERSION
            && proof.public_values.as_slice() == expected,
        "Expected the compressed proof for the pinned release journal",
    );
    Ok(())
}

pub fn verify(
    proof: &SP1ProofWithPublicValues,
    expected: &[u8],
    client: &impl Prover,
    key: &SP1VerifyingKey,
) -> Result<()> {
    check_metadata(proof, expected)?;
    client.verify(proof, key, None)?;
    Ok(())
}

/// The caller authenticates the compressed proof and release inputs before wrapping.
pub async fn wrap(bundle: SP1ProofWithPublicValues) -> Result<SP1ProofWithPublicValues> {
    let SP1Proof::Compressed(compressed) = bundle.proof else {
        bail!("Expected a verified compressed proof");
    };
    let worker = cpu_worker_builder().build().await?;
    let artifacts = worker.artifact_client();
    let engine = worker.prover_engine();
    let compression = artifacts.create_artifact()?;
    let shrink_wrap = artifacts.create_artifact()?;
    let plonk = artifacts.create_artifact()?;
    let context = TaskContext {
        proof_id: ProofId::new("r7-helios"),
        parent_id: None,
        parent_context: None,
        requester_id: RequesterId::new("r7-local-prover"),
    };
    artifacts.upload(&compression, *compressed).await?;
    engine.run_shrink_wrap(RawTaskRequest {
        inputs: vec![compression],
        outputs: vec![shrink_wrap.clone()],
        context: context.clone(),
    }).await?;
    engine.run_plonk(RawTaskRequest {
        inputs: vec![shrink_wrap],
        outputs: vec![plonk.clone()],
        context,
    }).await?;
    let wrapped = artifacts.download(&plonk).await?;
    Ok(SP1ProofWithPublicValues::new(
        SP1Proof::Plonk(wrapped),
        bundle.public_values,
        bundle.sp1_version,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sp1_sdk::SP1PublicValues;

    fn core_only() -> SP1ProofWithPublicValues {
        SP1ProofWithPublicValues::new(
            SP1Proof::Core(Vec::new()),
            SP1PublicValues::from(b"fixture"),
            super::super::CIRCUIT_VERSION.to_owned(),
        )
    }

    #[test]
    fn checks_canonical_handoff_framing() {
        let mut encoded = encode(&core_only()).unwrap();
        assert_eq!(decode(&encoded).unwrap().public_values.as_slice(), b"fixture");
        encoded.push(0);
        assert!(decode(&encoded).is_err());
    }

    #[test]
    fn requires_the_compressed_proof_kind() {
        assert!(check_metadata(&core_only(), b"fixture").is_err());
    }
}
