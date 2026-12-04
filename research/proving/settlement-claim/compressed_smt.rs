//! One-key transitions for the draft tagged singleton-compressed SHA3-256 tree.

use sha3::{Digest as _, Sha3_256};

pub type Hash = [u8; 32];

#[path = "compressed_multiproof.rs"]
pub mod multiproof;

const DEPTH_LIMIT: usize = 256;
const MAX_VALUE_BYTES: usize = 16 * 1024;
const EMPTY: Hash = [0; 32];

#[derive(Clone, Copy)]
pub struct Leaf<'a> {
    pub path: Hash,
    pub value: &'a [u8],
}

#[derive(Clone, Copy)]
pub enum Terminal<'a> {
    Empty,
    Leaf(Leaf<'a>),
}

pub struct PathWitness<'a> {
    pub terminal: Terminal<'a>,
    /// Digests at levels 0 through terminal depth minus one, including empty siblings.
    pub siblings: &'a [Hash],
}

/// Opening for the immediate sibling of a deleted, non-root leaf.
#[derive(Clone, Copy)]
pub enum SiblingOpening<'a> {
    Leaf(Leaf<'a>),
    Branch { left: Hash, right: Hash },
}

#[derive(Debug, Eq, PartialEq)]
pub enum WitnessError {
    Depth,
    Terminal,
    ValueSize,
    Root,
    Sibling,
    ZeroDigest,
}

impl<'a> PathWitness<'a> {
    /// Returns the value at `path` relative to the supplied trusted root.
    pub fn lookup(&self, root: &Hash, path: &Hash) -> Result<Option<&'a [u8]>, WitnessError> {
        self.authenticate(root, path)?;
        Ok(self.member_value(path))
    }

    /// Replaces or deletes one key. `Some(&[])` writes a present empty value.
    pub fn updated_root(
        &self,
        root: &Hash,
        path: &Hash,
        new_value: Option<&[u8]>,
        sibling: Option<SiblingOpening<'_>>,
    ) -> Result<Hash, WitnessError> {
        let old_digest = self.authenticate(root, path)?;
        let member = self.member_value(path);
        if new_value == member {
            return Ok(*root);
        }

        let (subtree, ancestors) = match new_value {
            Some(value) => {
                let digest = leaf_hash(Leaf { path: *path, value })?;
                let subtree = match self.terminal {
                    Terminal::Leaf(other) if other.path != *path => {
                        let fork = common_prefix(path, &other.path);
                        let mut branch = branch_at(path, fork, digest, old_digest)?;
                        for level in (self.siblings.len()..fork).rev() {
                            branch = branch_at(path, level, branch, EMPTY)?;
                        }
                        NonEmpty::Branch(branch)
                    }
                    _ => NonEmpty::Leaf(digest),
                };
                (subtree, self.siblings)
            }
            None => {
                let Some((immediate, ancestors)) = self.siblings.split_last() else {
                    return Ok(EMPTY);
                };
                let opening = sibling.ok_or(WitnessError::Sibling)?;
                let level = ancestors.len();
                let parent = match opening.authenticate(path, level, immediate)? {
                    leaf @ NonEmpty::Leaf(_) => leaf,
                    NonEmpty::Branch(digest) => {
                        NonEmpty::Branch(branch_at(path, level, EMPTY, digest)?)
                    }
                };
                (parent, ancestors)
            }
        };
        rebuild(path, subtree, ancestors)
    }

    fn member_value(&self, path: &Hash) -> Option<&'a [u8]> {
        match self.terminal {
            Terminal::Leaf(leaf) if leaf.path == *path => Some(leaf.value),
            _ => None,
        }
    }

    fn authenticate(&self, root: &Hash, path: &Hash) -> Result<Hash, WitnessError> {
        let depth = self.siblings.len();
        if depth > DEPTH_LIMIT {
            return Err(WitnessError::Depth);
        }
        if self.siblings.last() == Some(&EMPTY) {
            return Err(WitnessError::Terminal);
        }
        let terminal = match self.terminal {
            Terminal::Empty => EMPTY,
            Terminal::Leaf(leaf) => {
                if common_prefix(&leaf.path, path) < depth {
                    return Err(WitnessError::Terminal);
                }
                leaf_hash(leaf)?
            }
        };
        let mut digest = terminal;
        for (level, other) in self.siblings.iter().enumerate().rev() {
            digest = branch_at(path, level, digest, *other)?;
        }
        if digest != *root {
            return Err(WitnessError::Root);
        }
        Ok(terminal)
    }
}

impl SiblingOpening<'_> {
    fn authenticate(
        self,
        path: &Hash,
        level: usize,
        digest: &Hash,
    ) -> Result<NonEmpty, WitnessError> {
        let subtree = match self {
            Self::Leaf(leaf) if common_prefix(&leaf.path, path) == level => {
                NonEmpty::Leaf(leaf_hash(leaf)?)
            }
            Self::Branch { left, right } if left != EMPTY || right != EMPTY => {
                NonEmpty::Branch(branch_hash(left, right)?)
            }
            _ => return Err(WitnessError::Sibling),
        };
        if subtree.digest() != *digest {
            return Err(WitnessError::Sibling);
        }
        Ok(subtree)
    }
}

enum NonEmpty {
    Leaf(Hash),
    Branch(Hash),
}

impl NonEmpty {
    fn digest(&self) -> Hash {
        match *self {
            Self::Leaf(hash) | Self::Branch(hash) => hash,
        }
    }
}

fn rebuild(path: &Hash, mut subtree: NonEmpty, siblings: &[Hash]) -> Result<Hash, WitnessError> {
    for (level, sibling) in siblings.iter().enumerate().rev() {
        if *sibling == EMPTY && matches!(subtree, NonEmpty::Leaf(_)) {
            continue;
        }
        subtree = NonEmpty::Branch(branch_at(path, level, subtree.digest(), *sibling)?);
    }
    Ok(subtree.digest())
}

fn common_prefix(left: &Hash, right: &Hash) -> usize {
    for (index, (a, b)) in left.iter().zip(right).enumerate() {
        let differing = a ^ b;
        if differing != 0 {
            return index * 8 + differing.leading_zeros() as usize;
        }
    }
    DEPTH_LIMIT
}

fn bit(path: &Hash, depth: usize) -> bool {
    path[depth / 8] & (0x80 >> (depth % 8)) != 0
}

fn branch_at(path: &Hash, level: usize, child: Hash, sibling: Hash) -> Result<Hash, WitnessError> {
    if bit(path, level) {
        branch_hash(sibling, child)
    } else {
        branch_hash(child, sibling)
    }
}

fn leaf_hash(leaf: Leaf<'_>) -> Result<Hash, WitnessError> {
    if leaf.value.len() > MAX_VALUE_BYTES {
        return Err(WitnessError::ValueSize);
    }
    hash(&[&[0], &leaf.path, leaf.value])
}

fn branch_hash(left: Hash, right: Hash) -> Result<Hash, WitnessError> {
    hash(&[&[1], &left, &right])
}

fn hash(parts: &[&[u8]]) -> Result<Hash, WitnessError> {
    let digest = sha3(parts);
    if digest == EMPTY {
        return Err(WitnessError::ZeroDigest);
    }
    Ok(digest)
}

fn sha3(parts: &[&[u8]]) -> Hash {
    let mut hasher = Sha3_256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

#[cfg(test)]
#[path = "compressed_smt_tests.rs"]
mod tests;
