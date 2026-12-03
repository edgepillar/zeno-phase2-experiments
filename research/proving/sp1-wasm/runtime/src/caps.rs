use alloc::collections::{BTreeMap, BTreeSet};

use crate::{
    Path, ReplayError, State, StateView,
    commitments::{ZERO, settlement_path},
    sparse::SparseWitness,
    wire::{asset, read_u16, take},
};

pub(crate) const MAX_ASSETS: usize = 16;

pub(crate) enum Caps<'a> {
    Fixture(BTreeMap<Path, Path>),
    Authenticated {
        domain_id: u32,
        proof: Option<(State, SparseWitness<'a>)>,
        reads: BTreeSet<Path>,
    },
}

impl<'a> Caps<'a> {
    pub(crate) fn read_fixture(fields: &mut &[u8]) -> Result<Self, ReplayError> {
        let count = read_u16(fields)?;
        let mut caps = BTreeMap::new();
        for _ in 0..count {
            let id = asset(fields)?;
            if caps.last_key_value().is_some_and(|(last, _)| *last >= id) {
                return Err(ReplayError::Witness);
            }
            caps.insert(id, take(fields)?);
        }
        Ok(Self::Fixture(caps))
    }

    pub(crate) fn read_authenticated(
        fields: &mut &'a [u8],
        domain_id: u32,
        root: Path,
    ) -> Result<Self, ReplayError> {
        let proof = match take(fields)? {
            [0] => None,
            [1] => {
                let (values, proof) =
                    SparseWitness::read(fields, MAX_ASSETS).map_err(|_| ReplayError::CapWitness)?;
                if proof.pre_root != root || proof.paths.is_empty() {
                    return Err(ReplayError::CapWitness);
                }
                Some((values, proof))
            }
            _ => return Err(ReplayError::CapWitness),
        };
        Ok(Self::Authenticated {
            domain_id,
            proof,
            reads: BTreeSet::new(),
        })
    }

    pub(crate) fn get(&mut self, asset: &Path) -> Result<Path, ReplayError> {
        match self {
            Self::Fixture(caps) => Ok(caps.get(asset).copied().unwrap_or(ZERO)),
            Self::Authenticated {
                domain_id,
                proof,
                reads,
            } => {
                let (values, proof) = proof.as_ref().ok_or(ReplayError::CapWitness)?;
                // Global StateRoot path for Settlement AssetConfig storage.
                let path = settlement_path(&[&[0x16], &domain_id.to_be_bytes(), asset]);
                let view = StateView {
                    values,
                    proven: Some(&proof.paths),
                };
                reads.insert(path);
                match view.get(&path).map_err(|_| ReplayError::CapWitness)? {
                    Some(value) => value.try_into().map_err(|_| ReplayError::CapWitness),
                    None => Ok(ZERO),
                }
            }
        }
    }

    pub(crate) fn finish(&self) -> Result<(), ReplayError> {
        if let Self::Authenticated {
            proof: Some((_, proof)),
            reads,
            ..
        } = self
            && proof.paths.iter().ne(reads.iter())
        {
            return Err(ReplayError::CapWitness);
        }
        Ok(())
    }
}
