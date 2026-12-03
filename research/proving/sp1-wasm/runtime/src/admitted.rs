use alloc::vec::Vec;
use zeno_settlement_claim::{
    prefix::AdmissionRecord,
    replay_witness::{encode_public_values, replay_admissions},
};

use crate::{
    Path, ReplayError, State,
    caps::Caps,
    commitments::hash,
    sparse::SparseWitness,
    transition::{FrameSource, Transition, apply},
    wire::{MAX_CODE, MAX_WITNESS, finish, read_u64, sized, take, write_bytes},
};

pub const ADMITTED_WITNESS: &[u8] = b"zeno:admitted-wasm-witness:v1\0";
const PUBLIC: &[u8] = b"zeno:admitted-wasm-transitions:v1\0";

pub(crate) struct AdmittedTransition<'a> {
    pub(crate) transition: Transition<'a>,
    pub(crate) state: State,
    pub(crate) proof: SparseWitness<'a>,
    pub(crate) caps: Caps<'a>,
}

impl<'a> AdmittedTransition<'a> {
    pub(crate) fn read(
        fields: &mut &'a [u8],
        batch: u64,
        chain_id: Path,
        pre: Path,
        record: AdmissionRecord<'a>,
    ) -> Result<Self, ReplayError> {
        let code = sized(fields, MAX_CODE)?;
        let (state, proof) = SparseWitness::read(fields, u16::MAX as usize)?;
        if proof.pre_root != pre {
            return Err(ReplayError::StateWitness);
        }
        let caps = Caps::read_authenticated(fields, record.domain_id, record.anchor.state_root)?;
        Ok(Self {
            transition: Transition {
                batch,
                index: record.global_index,
                caller: record.sender,
                input: record.input,
                code,
                frame: FrameSource::Admitted {
                    chain_id,
                    anchor: record.anchor,
                },
            },
            state,
            proof,
            caps,
        })
    }
}

/// Replay admitted calls and deposits against one linked L2 state history.
/// A verifier binds the public prefix, batch, runtime chain ID and initial root.
pub fn replay_admitted(witness: &[u8]) -> Result<Vec<u8>, ReplayError> {
    if witness.len() > MAX_WITNESS {
        return Err(ReplayError::Witness);
    }
    let mut fields = witness
        .strip_prefix(ADMITTED_WITNESS)
        .ok_or(ReplayError::Witness)?;
    let batch = read_u64(&mut fields)?;
    let chain_id: Path = take(&mut fields)?;
    let pre: Path = take(&mut fields)?;
    let admission = sized(&mut fields, MAX_WITNESS)?;
    let (summary, records) = replay_admissions(admission).map_err(ReplayError::Admission)?;

    let mut post = pre;
    let mut transitions = Vec::with_capacity(records.len());
    for record in records {
        let AdmittedTransition {
            transition,
            state,
            proof,
            mut caps,
        } = AdmittedTransition::read(&mut fields, batch, chain_id, post, record)?;
        let applied = apply(transition, state, Some(&proof), &mut caps)?;
        post = applied.post;
        transitions.push(applied);
    }
    finish(fields)?;

    let mut public = PUBLIC.to_vec();
    public.extend_from_slice(&hash(&[witness]));
    public.extend_from_slice(&batch.to_be_bytes());
    public.extend_from_slice(&chain_id);
    public.extend_from_slice(&pre);
    public.extend_from_slice(&post);
    let admission_public = encode_public_values(&summary).map_err(ReplayError::Admission)?;
    write_bytes(&mut public, &admission_public);
    public.extend_from_slice(&(transitions.len() as u16).to_be_bytes());
    for transition in transitions {
        transition.write(&mut public);
    }
    Ok(public)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::{env, fs, path::PathBuf};
    use super::*;
    use zeno_settlement_claim::{prefix::PrefixError, replay_witness::WitnessError};

    #[test]
    #[ignore = "requires the native Go admitted transition fixtures"]
    fn admitted_fixtures_match_go_and_reject_unproven_state() {
        let dir =
            PathBuf::from(env::var_os("ZENO_SP1_REPLAY_FIXTURES").expect("fixture directory"));
        let load =
            |name, extension| fs::read(dir.join(self::std::format!("{name}.{extension}"))).unwrap();
        for name in ["admitted-mixed", "admitted-resume"] {
            let witness = load(name, "witness");
            assert_eq!(
                replay_admitted(&witness).unwrap(),
                load(name, "public"),
                "{name}"
            );
        }
        assert!(matches!(
            replay_admitted(&load("admitted-wrong-prefix", "witness")),
            Err(ReplayError::Admission(WitnessError::Prefix(
                PrefixError::Endpoint
            )))
        ));
        assert!(matches!(
            replay_admitted(&load("admitted-wrong-state", "witness")),
            Err(ReplayError::StateWitness)
        ));
        for name in [
            "admitted-newer-cap",
            "admitted-other-domain-cap",
            "admitted-unproven-cap",
        ] {
            assert!(
                matches!(
                    replay_admitted(&load(name, "witness")),
                    Err(ReplayError::CapWitness)
                ),
                "{name}"
            );
        }
    }
}
