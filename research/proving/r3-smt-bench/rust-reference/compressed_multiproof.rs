//! Read-only verifier for the draft tagged SHA3-256 compressed multiproofs.

use alloc::{vec, vec::Vec};

use super::{DEPTH_LIMIT, EMPTY, Hash, MAX_VALUE_BYTES, bit, common_prefix, sha3};

const HEADER_BYTES: usize = 6;
const MAX_BYTES_PER_PATH: usize = DEPTH_LIMIT * 33 + 35 + MAX_VALUE_BYTES;
const SHA3_RATE_BYTES: usize = 136;

pub const MAX_PATHS: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Raw,
    ValueCommitted,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ProofError {
    Paths,
    Header,
    Incomplete,
    Opcode,
    Depth,
    LeafPath,
    LeafOpening,
    ValueSize,
    Branch,
    TrailingBytes,
    Root,
}

#[derive(Debug, Eq, PartialEq)]
pub struct VerifiedMultiproof<'a> {
    /// Openings in query order. Absent paths are `None` and values borrow the wire bytes.
    pub values: Vec<Option<&'a [u8]>>,
    /// FIPS 202 sponge permutations implied by the verification hash inputs.
    pub sha3_permutations: usize,
}

/// Authenticate a `ZMP1` or `ZMV1` packet against the caller's trusted root.
/// Supply distinct, prehashed paths in strictly increasing byte order.
pub fn verify<'a>(
    profile: Profile,
    root: &Hash,
    paths: &[Hash],
    wire: &'a [u8],
) -> Result<VerifiedMultiproof<'a>, ProofError> {
    if paths.is_empty() || paths.len() > MAX_PATHS || paths.windows(2).any(|p| p[0] >= p[1]) {
        return Err(ProofError::Paths);
    }
    let (header, body) = wire
        .split_first_chunk::<HEADER_BYTES>()
        .ok_or(ProofError::Header)?;
    let magic = match profile {
        Profile::Raw => b"ZMP1",
        Profile::ValueCommitted => b"ZMV1",
    };
    if &header[..4] != magic
        || usize::from(u16::from_be_bytes([header[4], header[5]])) != paths.len()
        || body.len() > paths.len() * MAX_BYTES_PER_PATH
    {
        return Err(ProofError::Header);
    }
    let mut reader = Reader {
        profile,
        rest: body,
        values: vec![None; paths.len()],
        permutations: 0,
    };
    let tree = reader.read_tree(paths)?;
    if !reader.rest.is_empty() {
        return Err(ProofError::TrailingBytes);
    }
    if tree.digest != *root {
        return Err(ProofError::Root);
    }
    Ok(VerifiedMultiproof {
        values: reader.values,
        sha3_permutations: reader.permutations,
    })
}

struct Subtree {
    digest: Hash,
    leaf: bool,
}

impl Subtree {
    fn unopened(digest: Hash) -> Self {
        Self {
            digest,
            leaf: false,
        }
    }
}

enum Frame<'p> {
    AwaitLeft { right: Subtree },
    AwaitRight { left: Subtree },
    OpenRight { paths: &'p [Hash], offset: usize },
}

struct Reader<'a> {
    profile: Profile,
    rest: &'a [u8],
    values: Vec<Option<&'a [u8]>>,
    permutations: usize,
}

impl<'a> Reader<'a> {
    fn read_tree(&mut self, mut paths: &[Hash]) -> Result<Subtree, ProofError> {
        let mut frames = Vec::new();
        let mut offset = 0;
        'visit: loop {
            let depth = frames.len();
            let [opcode] = *self.read()?;
            let mut node = match opcode {
                0x00 => Subtree::unopened(EMPTY),
                0x01 | 0x02 => self.leaf(opcode, paths, offset, depth)?,
                0x10 | 0x11 => {
                    if depth >= DEPTH_LIMIT {
                        return Err(ProofError::Depth);
                    }
                    let cut = paths.partition_point(|path| !bit(path, depth));
                    let mut sibling = EMPTY;
                    if opcode == 0x11 {
                        if cut != 0 && cut != paths.len() {
                            return Err(ProofError::Branch);
                        }
                        sibling = *self.read()?;
                        if sibling == EMPTY {
                            return Err(ProofError::Branch);
                        }
                    }
                    let frame = if cut == 0 {
                        Frame::AwaitRight {
                            left: Subtree::unopened(sibling),
                        }
                    } else if cut == paths.len() {
                        Frame::AwaitLeft {
                            right: Subtree::unopened(sibling),
                        }
                    } else {
                        let (left, right) = paths.split_at(cut);
                        paths = left;
                        Frame::OpenRight {
                            paths: right,
                            offset: offset + cut,
                        }
                    };
                    frames.push(frame);
                    continue;
                }
                _ => return Err(ProofError::Opcode),
            };

            // Reduce completed ancestors until the next right subtree needs an opening.
            while let Some(frame) = frames.pop() {
                node = match frame {
                    Frame::AwaitLeft { right } => self.branch(node, right)?,
                    Frame::AwaitRight { left } => self.branch(left, node)?,
                    Frame::OpenRight {
                        paths: right,
                        offset: first,
                    } => {
                        paths = right;
                        offset = first;
                        frames.push(Frame::AwaitRight { left: node });
                        continue 'visit;
                    }
                };
            }
            return Ok(node);
        }
    }

    fn leaf(
        &mut self,
        opcode: u8,
        paths: &[Hash],
        offset: usize,
        depth: usize,
    ) -> Result<Subtree, ProofError> {
        let path = self.read::<32>()?;
        if common_prefix(&paths[0], path) < depth {
            return Err(ProofError::LeafPath);
        }
        let member = paths.binary_search(path).ok();
        let digest = if opcode == 0x02 {
            if self.profile != Profile::ValueCommitted || member.is_some() {
                return Err(ProofError::LeafOpening);
            }
            let commitment = self.read::<32>()?;
            self.hash(&[&[3], path, commitment])
        } else {
            if self.profile == Profile::ValueCommitted && member.is_none() {
                return Err(ProofError::LeafOpening);
            }
            let length = usize::from(u16::from_be_bytes(*self.read()?));
            if length > MAX_VALUE_BYTES {
                return Err(ProofError::ValueSize);
            }
            let (value, rest) = self
                .rest
                .split_at_checked(length)
                .ok_or(ProofError::Incomplete)?;
            self.rest = rest;
            if let Some(index) = member {
                self.values[offset + index] = Some(value);
            }
            match self.profile {
                Profile::Raw => self.hash(&[&[0], path, value]),
                Profile::ValueCommitted => {
                    let commitment = self.hash(&[&[2], value]);
                    self.hash(&[&[3], path, &commitment])
                }
            }
        };
        Ok(Subtree { digest, leaf: true })
    }

    fn branch(&mut self, left: Subtree, right: Subtree) -> Result<Subtree, ProofError> {
        if (left.digest == EMPTY && (right.digest == EMPTY || right.leaf))
            || (right.digest == EMPTY && left.leaf)
        {
            return Err(ProofError::Branch);
        }
        Ok(Subtree::unopened(self.hash(&[
            &[1],
            &left.digest,
            &right.digest,
        ])))
    }

    fn read<const N: usize>(&mut self) -> Result<&'a [u8; N], ProofError> {
        let (bytes, rest) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or(ProofError::Incomplete)?;
        self.rest = rest;
        Ok(bytes)
    }

    fn hash(&mut self, parts: &[&[u8]]) -> Hash {
        let length = parts.iter().map(|part| part.len()).sum::<usize>();
        self.permutations += length / SHA3_RATE_BYTES + 1;
        sha3(parts)
    }
}

#[cfg(test)]
#[path = "compressed_multiproof_tests.rs"]
mod tests;
