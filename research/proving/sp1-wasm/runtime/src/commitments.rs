use alloc::vec::Vec;
use sha3::{Digest, Sha3_256};

use crate::{Path, State};

pub(crate) const ZERO: Path = [0; 32];

// Raw address of the embedded Settlement contract.
const SETTLEMENT_ADDRESS: [u8; 20] = [
    0x01, 0xb3, 0xb6, 0xe5, 0xad, 0xcb, 0x4d, 0x0c, 0xad, 0x7f, 0xce, 0xf3, 0x35, 0x98, 0xc6, 0x31,
    0x8c, 0x63, 0x18, 0xc0,
];

pub(crate) fn hash(parts: &[&[u8]]) -> Path {
    let mut h = Sha3_256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

pub(crate) fn settlement_path(key: &[&[u8]]) -> Path {
    let mut h = Sha3_256::new();
    h.update([0x03]);
    h.update(SETTLEMENT_ADDRESS);
    h.update([0x04]);
    for part in key {
        h.update(part);
    }
    h.finalize().into()
}

// Phase 1 uses an untagged full-depth sparse tree with constant-zero empty subtrees.
pub(crate) fn state_root(state: &State) -> Path {
    let leaves: Vec<_> = state
        .iter()
        .map(|(path, value)| (path, value.as_slice()))
        .collect();
    subtree(&leaves, 0)
}

fn subtree(leaves: &[(&Path, &[u8])], depth: usize) -> Path {
    match leaves {
        [] => ZERO,
        [(path, value)] => {
            let mut leaf = hash(&[*path, value]);
            for level in (depth..256).rev() {
                leaf = if bit(path, level) {
                    node(&ZERO, &leaf)
                } else {
                    node(&leaf, &ZERO)
                };
            }
            leaf
        }
        _ => {
            let split = leaves.partition_point(|(path, _)| !bit(path, depth));
            let (left, right) = leaves.split_at(split);
            node(&subtree(left, depth + 1), &subtree(right, depth + 1))
        }
    }
}

pub(crate) fn bit(path: &Path, depth: usize) -> bool {
    path[depth / 8] & (0x80 >> (depth % 8)) != 0
}

pub(crate) fn node(left: &Path, right: &Path) -> Path {
    if *left == ZERO && *right == ZERO {
        ZERO
    } else {
        let mut preimage = [0; 64];
        preimage[..32].copy_from_slice(left);
        preimage[32..].copy_from_slice(right);
        Sha3_256::digest(preimage).into()
    }
}

pub(crate) fn merkle_root<'a>(elements: impl Iterator<Item = &'a [u8]>) -> Path {
    merkle_root_from_leaves(elements.map(merkle_leaf).collect())
}

pub(crate) fn merkle_leaf(raw: &[u8]) -> Path {
    hash(&[&[0], raw])
}

pub(crate) fn merkle_root_from_leaves(mut level: Vec<Path>) -> Path {
    let mut width = level.len();
    while width > 1 {
        for i in (0..width).step_by(2) {
            level[i / 2] = if i + 1 == width {
                level[i]
            } else {
                hash(&[&[1], &level[i], &level[i + 1]])
            };
        }
        width = width.div_ceil(2);
    }
    level.first().copied().unwrap_or(ZERO)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_internal_node_matches_the_streamed_commitment() {
        let left = [0xa5; 32];
        let right = [0x5a; 32];
        for (a, b) in [(&left, &right), (&ZERO, &right), (&left, &ZERO)] {
            assert_eq!(node(a, b), hash(&[a, b]));
        }
        assert_eq!(node(&ZERO, &ZERO), ZERO);
    }
}
