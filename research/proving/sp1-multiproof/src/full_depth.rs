use sha3::{Digest, Sha3_256};
use zeno_settlement_claim::compressed_smt::{Hash, multiproof::MAX_PATHS};

const DEPTH: usize = 256;
const ZERO: Hash = [0; 32];
const ROW_BYTES: usize = 32 + 1 + 4 + 32;
const PRESENT_32: [u8; 5] = [1, 0, 0, 0, 32];
type Row = [u8; ROW_BYTES];

pub(super) struct Verified<'a> {
    pub root: &'a Hash,
    pub count: &'a [u8; 2],
    rows: &'a [Row],
}

impl<'a> Verified<'a> {
    pub fn openings(&self) -> impl Iterator<Item = (&'a Hash, Option<&'a [u8]>)> {
        self.rows.iter().map(|row| {
            let (path, tail) = row.split_first_chunk::<32>().expect("fixed row path");
            (path, Some(&tail[PRESENT_32.len()..]))
        })
    }
}

// Use the Phase 1 sparse frontier with the benchmark's fixed 32-byte members.
pub(super) fn verify(input: &[u8]) -> Option<Verified<'_>> {
    let (root, rest) = input.split_first_chunk::<32>()?;
    let (count, rest) = rest.split_first_chunk::<2>()?;
    let row_count = usize::from(u16::from_be_bytes(*count));
    if !(1..=MAX_PATHS).contains(&row_count) {
        return None;
    }
    let (rows, rest) = rest.split_at_checked(row_count * ROW_BYTES)?;
    let (rows, _) = rows.as_chunks::<ROW_BYTES>();
    if rows.iter().any(|row| row[32..37] != PRESENT_32)
        || rows.windows(2).any(|pair| pair[0][..32] >= pair[1][..32])
    {
        return None;
    }
    let (slots, rest) = rest.split_first_chunk::<4>()?;
    let slots = u32::from_be_bytes(*slots) as usize;
    if slots == 0 || slots > row_count * DEPTH {
        return None;
    }
    let (bitmap, siblings) = rest.split_at_checked(slots.div_ceil(8))?;
    if slots % 8 != 0 && bitmap.last()? & (0xff >> (slots % 8)) != 0 {
        return None;
    }
    let nonzero = bitmap
        .iter()
        .map(|byte| byte.count_ones() as usize)
        .sum::<usize>();
    if siblings.len() != nonzero * 32 {
        return None;
    }

    let mut frontier = Frontier {
        bitmap,
        siblings,
        slots,
        next: 0,
    };
    if fold(rows, 0, &mut frontier)? != *root
        || frontier.next != slots
        || !frontier.siblings.is_empty()
    {
        return None;
    }
    Some(Verified { root, count, rows })
}

struct Frontier<'a> {
    bitmap: &'a [u8],
    siblings: &'a [u8],
    slots: usize,
    next: usize,
}

impl Frontier<'_> {
    fn take(&mut self) -> Option<Hash> {
        let i = self.next;
        if i >= self.slots {
            return None;
        }
        self.next += 1;
        if self.bitmap[i / 8] & (0x80 >> (i % 8)) == 0 {
            return Some(ZERO);
        }
        let (hash, rest) = self.siblings.split_first_chunk::<32>()?;
        self.siblings = rest;
        (*hash != ZERO).then_some(*hash)
    }
}

fn fold(rows: &[Row], depth: usize, frontier: &mut Frontier<'_>) -> Option<Hash> {
    if rows.is_empty() {
        return frontier.take();
    }
    if depth == DEPTH {
        let [row] = rows else { return None };
        return Some(hash(&row[..32], &row[37..]));
    }
    let split = rows.partition_point(|row| row[depth / 8] & (0x80 >> (depth % 8)) == 0);
    let left = fold(&rows[..split], depth + 1, frontier)?;
    let right = fold(&rows[split..], depth + 1, frontier)?;
    if left == ZERO && right == ZERO {
        return Some(ZERO);
    }
    Some(hash(&left, &right))
}

fn hash(left: &[u8], right: &[u8]) -> Hash {
    let mut digest = Sha3_256::new();
    digest.update(left);
    digest.update(right);
    digest.finalize().into()
}
