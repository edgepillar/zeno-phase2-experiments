use crate::{
    Path, ReplayError, State,
    commitments::{ZERO, bit, hash, node},
    deployment::CHUNK_BYTES,
    sparse::SparseWitness,
    transition::MAX_EXECUTION_RESULT,
    wire::{MAX_STATE_VALUE, cut, finish, read_u16, read_u32, read_u64, sized, take},
};

const MAX_PROOF: usize = 99 + 256 * 32 + 4 + MAX_STATE_VALUE;

pub(crate) struct DaRecord<'a> {
    pub(crate) result: &'a [u8],
    pub(crate) chunk: &'a [u8],
}

/// Verify one native DA record and return the result and any raw deployment chunk.
pub(crate) fn read_record<'a>(
    fields: &mut &'a [u8],
    index: u64,
    input: &[u8],
    state: &State,
    proof: &SparseWitness<'_>,
) -> Result<DaRecord<'a>, ReplayError> {
    if read_u64(fields)? != index
        || sized(fields, input.len())? != input
        || read_u32(fields)? as usize != proof.paths.len()
    {
        return Err(ReplayError::DaWitness);
    }
    for path in &proof.paths {
        if take::<32>(fields)? != *path {
            return Err(ReplayError::DaWitness);
        }
        let value = state.get(path).map(|value| value.as_slice());
        let length = read_u32(fields)?;
        let encoded = match length {
            u32::MAX => None,
            len if len as usize <= MAX_STATE_VALUE => Some(cut(fields, len as usize)?),
            _ => return Err(ReplayError::DaWitness),
        };
        if encoded != value {
            return Err(ReplayError::DaWitness);
        }
        verify_proof(sized(fields, MAX_PROOF)?, path, value, proof.pre_root)?;
    }
    let result = sized(fields, MAX_EXECUTION_RESULT)?;
    let chunk = if input.first() == Some(&3) {
        sized(fields, CHUNK_BYTES)?
    } else {
        &[]
    };
    Ok(DaRecord { result, chunk })
}

fn verify_proof(
    mut raw: &[u8],
    path: &Path,
    value: Option<&[u8]>,
    root: Path,
) -> Result<(), ReplayError> {
    let leaf = value.map_or(ZERO, |value| hash(&[path, value]));
    if take::<1>(&mut raw)? != [u8::from(value.is_some())]
        || take::<32>(&mut raw)? != *path
        || take::<32>(&mut raw)? != leaf
    {
        return Err(ReplayError::DaWitness);
    }
    let bitmap: Path = take(&mut raw)?;
    let count = read_u16(&mut raw)? as usize;
    if count
        != bitmap
            .iter()
            .map(|byte| byte.count_ones() as usize)
            .sum::<usize>()
    {
        return Err(ReplayError::DaWitness);
    }
    let mut siblings = cut(&mut raw, count * 32)?;
    if let Some(value) = value
        && sized(&mut raw, MAX_STATE_VALUE)? != value
    {
        return Err(ReplayError::DaWitness);
    }
    finish(raw)?;
    let mut current = leaf;
    for index in 0..256 {
        let sibling = if bit(&bitmap, index) {
            let sibling = take(&mut siblings)?;
            if sibling == ZERO {
                return Err(ReplayError::DaWitness);
            }
            sibling
        } else {
            ZERO
        };
        current = if bit(path, 255 - index) {
            node(&sibling, &current)
        } else {
            node(&current, &sibling)
        };
    }
    if current != root {
        return Err(ReplayError::DaWitness);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;
    use crate::commitments::state_root;

    #[test]
    fn verifies_a_present_empty_value_as_inclusion() {
        let path = [0x42; 32];
        let root = state_root(&State::from([(path, Vec::new())]));
        let mut proof = Vec::from([1u8]);
        proof.extend_from_slice(&path);
        proof.extend_from_slice(&hash(&[&path, &[]]));
        proof.extend_from_slice(&[0; 32 + 2 + 4]);
        assert!(verify_proof(&proof, &path, Some(&[]), root).is_ok());
        assert!(matches!(
            verify_proof(&proof, &path, None, root),
            Err(ReplayError::DaWitness)
        ));
    }
}
