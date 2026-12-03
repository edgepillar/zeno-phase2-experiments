use alloc::vec::Vec;

use crate::{
    Path, ReplayError, State,
    commitments::{ZERO, bit, hash, node},
    wire::{MAX_STATE_VALUE, cut, read_u16, read_u32, sized, take},
};

pub(crate) struct SparseWitness<'a> {
    pub(crate) paths: Vec<Path>,
    pub(crate) pre_root: Path,
    bitmap: &'a [u8],
    siblings: &'a [u8],
    slots: usize,
}

impl<'a> SparseWitness<'a> {
    pub(crate) fn read(
        fields: &mut &'a [u8],
        max_paths: usize,
    ) -> Result<(State, Self), ReplayError> {
        let pre_root = take(fields)?;
        let count = read_u16(fields)? as usize;
        if count > max_paths || count > fields.len() / 33 {
            return Err(ReplayError::StateWitness);
        }
        let mut paths = Vec::with_capacity(count);
        let mut values = State::new();
        for _ in 0..count {
            let path = take(fields)?;
            if paths.last().is_some_and(|last| *last >= path) {
                return Err(ReplayError::StateWitness);
            }
            paths.push(path);
            match take(fields)? {
                [0] => {}
                [1] => {
                    values.insert(path, sized(fields, MAX_STATE_VALUE)?.to_vec());
                }
                _ => return Err(ReplayError::StateWitness),
            }
        }
        let slots = read_u32(fields)? as usize;
        if (count == 0) != (slots == 0) || slots > count * 256 {
            return Err(ReplayError::StateWitness);
        }
        let bitmap = cut(fields, slots.div_ceil(8))?;
        if slots % 8 != 0 && bitmap[bitmap.len() - 1] & (0xff >> (slots % 8)) != 0 {
            return Err(ReplayError::StateWitness);
        }
        let nonzero: usize = bitmap.iter().map(|byte| byte.count_ones() as usize).sum();
        let siblings = cut(fields, nonzero * 32)?;
        let proof = Self {
            paths,
            pre_root,
            bitmap,
            siblings,
            slots,
        };
        if count != 0 && proof.root(&values)? != pre_root {
            return Err(ReplayError::StateWitness);
        }
        Ok((values, proof))
    }

    pub(crate) fn root(&self, values: &State) -> Result<Path, ReplayError> {
        let mut frontier = Frontier {
            bitmap: self.bitmap,
            siblings: self.siblings,
            next: 0,
            slots: self.slots,
        };
        let root = fold(&self.paths, 0, values, &mut frontier)?;
        if frontier.next != self.slots || !frontier.siblings.is_empty() {
            return Err(ReplayError::StateWitness);
        }
        Ok(root)
    }
}

struct Frontier<'a> {
    bitmap: &'a [u8],
    siblings: &'a [u8],
    next: usize,
    slots: usize,
}

impl Frontier<'_> {
    fn read(&mut self) -> Result<Path, ReplayError> {
        let i = self.next;
        if i >= self.slots {
            return Err(ReplayError::StateWitness);
        }
        self.next += 1;
        if self.bitmap[i / 8] & (0x80 >> (i % 8)) == 0 {
            return Ok(ZERO);
        }
        let sibling = take(&mut self.siblings)?;
        if sibling == ZERO {
            return Err(ReplayError::StateWitness);
        }
        Ok(sibling)
    }
}

fn fold(
    paths: &[Path],
    depth: usize,
    values: &State,
    frontier: &mut Frontier<'_>,
) -> Result<Path, ReplayError> {
    if paths.is_empty() {
        return frontier.read();
    }
    if depth == 256 {
        let path = &paths[0];
        return Ok(values.get(path).map_or(ZERO, |value| hash(&[path, value])));
    }
    let split = paths.partition_point(|path| !bit(path, depth));
    let (left, right) = paths.split_at(split);
    let left = fold(left, depth + 1, values, frontier)?;
    let right = fold(right, depth + 1, values, frontier)?;
    Ok(node(&left, &right))
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::{StateView, commitments::state_root};

    #[test]
    fn authenticates_a_leaf_and_preserves_an_opaque_sibling() {
        let left = [0; 32];
        let mut right = [0; 32];
        right[0] = 0x80;
        let mut full = State::from([(left, Vec::new()), (right, vec![42])]);
        let mut right_branch = hash(&[&right, &[42]]);
        for _ in 1..256 {
            right_branch = node(&right_branch, &ZERO);
        }
        let mut witness = state_root(&full).to_vec();
        witness.extend_from_slice(&1u16.to_be_bytes());
        witness.extend_from_slice(&left);
        witness.push(1);
        witness.extend_from_slice(&0u32.to_be_bytes());
        witness.extend_from_slice(&256u32.to_be_bytes());
        let mut bitmap = [0; 32];
        bitmap[31] = 1;
        witness.extend_from_slice(&bitmap);
        witness.extend_from_slice(&right_branch);

        let (mut values, proof) = SparseWitness::read(&mut witness.as_slice(), 1).unwrap();
        let view = StateView {
            values: &values,
            proven: Some(&proof.paths),
        };
        assert_eq!(view.get(&left).unwrap(), Some(&[][..]));
        assert!(matches!(view.get(&right), Err(ReplayError::StateWitness)));
        full.remove(&left);
        values.remove(&left);
        assert_eq!(proof.root(&values).unwrap(), state_root(&full));

        witness[0] ^= 1;
        assert!(matches!(
            SparseWitness::read(&mut witness.as_slice(), 1),
            Err(ReplayError::StateWitness)
        ));
    }
}
