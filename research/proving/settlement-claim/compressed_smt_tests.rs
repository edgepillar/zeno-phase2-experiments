use alloc::{vec, vec::Vec};

use super::*;

fn decode_hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

fn digest(value: &str) -> Hash {
    decode_hex(value).try_into().unwrap()
}

fn split<'a, 'b>(entries: &'a [Leaf<'b>], depth: usize) -> (&'a [Leaf<'b>], &'a [Leaf<'b>]) {
    entries.split_at(entries.partition_point(|leaf| !bit(&leaf.path, depth)))
}

fn root(entries: &[Leaf<'_>], depth: usize) -> Hash {
    match entries {
        [] => EMPTY,
        [leaf] => leaf_hash(*leaf).unwrap(),
        _ => {
            let (left, right) = split(entries, depth);
            branch_hash(root(left, depth + 1), root(right, depth + 1)).unwrap()
        }
    }
}

fn witness<'a>(
    mut entries: &[Leaf<'a>],
    query: &Hash,
) -> (Terminal<'a>, Vec<Hash>, Option<SiblingOpening<'a>>) {
    let mut siblings = Vec::new();
    let mut opening = None;
    while entries.len() > 1 {
        let depth = siblings.len();
        let (left, right) = split(entries, depth);
        let (child, sibling) = if bit(query, depth) {
            (right, left)
        } else {
            (left, right)
        };
        entries = child;
        siblings.push(root(sibling, depth + 1));
        opening = match sibling {
            [] => None,
            [leaf] => Some(SiblingOpening::Leaf(*leaf)),
            _ => {
                let (left, right) = split(sibling, depth + 1);
                Some(SiblingOpening::Branch {
                    left: root(left, depth + 2),
                    right: root(right, depth + 2),
                })
            }
        };
    }
    let terminal = entries
        .first()
        .copied()
        .map_or(Terminal::Empty, Terminal::Leaf);
    (terminal, siblings, opening)
}

#[test]
fn compressed_smt_transitions_match_shared_vectors() {
    let mut count = 0;
    for line in include_str!("testdata/compressed-smt-transitions.txt").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let fields: Vec<_> = line.split('|').collect();
        let [
            name,
            entries,
            query,
            replacement,
            kind,
            depth,
            before,
            after,
        ]: [&str; 8] = fields.try_into().unwrap();
        let owned: Vec<_> = entries
            .split(',')
            .filter(|entry| *entry != "-")
            .map(|entry| {
                let (path, value) = entry.split_once(':').unwrap();
                (digest(path), decode_hex(value))
            })
            .collect();
        let query = digest(query);
        let replacement = (replacement != "-").then(|| decode_hex(replacement));
        let before = digest(before);
        let after = digest(after);
        let mut leaves: Vec<_> = owned
            .iter()
            .map(|(path, value)| Leaf { path: *path, value })
            .collect();
        leaves.sort_unstable_by_key(|leaf| leaf.path);
        assert!(
            leaves.windows(2).all(|pair| pair[0].path < pair[1].path),
            "{name}"
        );
        assert_eq!(root(&leaves, 0), before, "{name}");

        let old = leaves.binary_search_by_key(&query, |leaf| leaf.path);
        let (terminal, siblings, opening) = witness(&leaves, &query);
        let actual_kind = match terminal {
            Terminal::Empty => "empty",
            Terminal::Leaf(leaf) if leaf.path == query => "member",
            Terminal::Leaf(_) => "neighbor",
        };
        assert_eq!(actual_kind, kind, "{name}");
        assert_eq!(siblings.len(), depth.parse::<usize>().unwrap(), "{name}");
        let proof = PathWitness {
            terminal,
            siblings: &siblings,
        };
        assert_eq!(
            proof.lookup(&before, &query).unwrap(),
            old.ok().map(|index| leaves[index].value),
            "{name}"
        );
        let needs_opening = old.is_ok() && replacement.is_none() && !siblings.is_empty();
        let supplied = if needs_opening { opening } else { None };
        assert_eq!(
            proof
                .updated_root(&before, &query, replacement.as_deref(), supplied)
                .unwrap(),
            after,
            "{name}"
        );
        if needs_opening {
            assert_eq!(
                proof.updated_root(&before, &query, None, None),
                Err(WitnessError::Sibling),
                "{name}"
            );
        }

        match (old, replacement.as_deref()) {
            (Ok(index), Some(value)) => leaves[index].value = value,
            (Ok(index), None) => {
                leaves.remove(index);
            }
            (Err(index), Some(value)) => leaves.insert(index, Leaf { path: query, value }),
            (Err(_), None) => {}
        }
        assert_eq!(root(&leaves, 0), after, "{name}");
        count += 1;
    }
    assert_eq!(count, 12);
}

#[test]
fn compressed_smt_roots_match_the_phase3_host_fixtures() {
    let mut sizes = Vec::new();
    for line in include_str!("testdata/compressed-smt-transitions.txt").lines() {
        let Some(anchor) = line.strip_prefix("# phase3|") else {
            continue;
        };
        let (size, expected) = anchor.split_once('|').unwrap();
        let size = size.parse::<u64>().unwrap();
        sizes.push(size);
        let entries: Vec<_> = (0..size)
            .map(|index| {
                let counter = index.to_be_bytes();
                (
                    hash(&[b"zeno-smt-rfc/path/", &counter]).unwrap(),
                    hash(&[b"zeno-smt-rfc/value/", &counter]).unwrap(),
                )
            })
            .collect();
        let mut leaves: Vec<_> = entries
            .iter()
            .map(|(path, value)| Leaf { path: *path, value })
            .collect();
        leaves.sort_unstable_by_key(|leaf| leaf.path);
        assert_eq!(root(&leaves, 0), digest(expected), "{size} leaves");
    }
    assert_eq!(sizes, [1024, 4096]);
}

#[test]
fn compressed_smt_accepts_the_value_budget() {
    let proof = PathWitness {
        terminal: Terminal::Empty,
        siblings: &[],
    };
    let value = vec![0x7a; MAX_VALUE_BYTES];
    assert_eq!(
        proof
            .updated_root(&EMPTY, &EMPTY, Some(&value), None)
            .unwrap(),
        leaf_hash(Leaf {
            path: EMPTY,
            value: &value
        })
        .unwrap(),
    );
    let oversized = vec![0x7a; MAX_VALUE_BYTES + 1];
    assert_eq!(
        proof.updated_root(&EMPTY, &EMPTY, Some(&oversized), None),
        Err(WitnessError::ValueSize)
    );
}
