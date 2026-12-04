extern crate std;

use alloc::{collections::BTreeSet, vec::Vec};
use std::io::{self, Read as _};

use super::*;

#[test]
fn verifies_present_empty_value_and_neighbor() {
    let path = [0x31; 32];
    let root = sha3(&[&[0], &path]);
    let mut wire = b"ZMP1\0\x02\x01".to_vec();
    wire.extend_from_slice(&path);
    wire.extend_from_slice(&[0, 0]);
    let paths = [EMPTY, path];
    let got = verify(Profile::Raw, &root, &paths, &wire).unwrap();
    assert_eq!(got.values, [None, Some(&[][..])]);
    assert_eq!(got.sha3_permutations, 1);
    assert_eq!(
        verify(Profile::Raw, &root, &[path, EMPTY], &wire),
        Err(ProofError::Paths)
    );
    assert_eq!(
        verify(Profile::Raw, &root, &paths, &wire[..wire.len() - 1]),
        Err(ProofError::Incomplete)
    );
}

#[test]
fn verifies_empty_root_at_query_limit() {
    let paths: Vec<Hash> = (0..=MAX_PATHS)
        .map(|i| {
            let mut path = EMPTY;
            path[..2].copy_from_slice(&(i as u16).to_be_bytes());
            path
        })
        .collect();
    let wire = b"ZMV1\x04\0\0";
    let got = verify(Profile::ValueCommitted, &EMPTY, &paths[..MAX_PATHS], wire).unwrap();
    assert_eq!(got.values.len(), MAX_PATHS);
    assert!(got.values.iter().all(Option::is_none));
    assert_eq!(got.sha3_permutations, 0);
    assert_eq!(
        verify(Profile::ValueCommitted, &EMPTY, &paths, wire),
        Err(ProofError::Paths)
    );
}

fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0 && text.bytes().all(|c| c.is_ascii_hexdigit()));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn phase3_corpus() -> Vec<(Hash, Hash)> {
    let mut leaves: Vec<_> = (0..4096_u64)
        .map(|index| {
            let n = index.to_be_bytes();
            (
                sha3(&[b"zeno-smt-rfc/path/", &n]),
                sha3(&[b"zeno-smt-rfc/value/", &n]),
            )
        })
        .collect();
    leaves.sort_unstable_by_key(|(path, _)| *path);
    leaves
}

fn phase3_queries(
    leaves: &[(Hash, Hash)],
    count: usize,
) -> (Vec<Hash>, Vec<Option<Vec<u8>>>, usize) {
    let mut paths = Vec::with_capacity(count);
    let mut expected = Vec::with_capacity(count);
    let mut raw_single_permutations = 0;
    for i in 0..count {
        let index = i * leaves.len() / count;
        let (path, value) = leaves[index];
        let prefix_before = index
            .checked_sub(1)
            .map_or(0, |prev| common_prefix(&path, &leaves[prev].0));
        let prefix_after = leaves
            .get(index + 1)
            .map_or(0, |(next, _)| common_prefix(&path, next));
        // One branch per bit through the first unique prefix and one raw leaf hash.
        raw_single_permutations += prefix_before.max(prefix_after) + 2;
        paths.push(path);
        expected.push(Some(value.to_vec()));
    }
    (paths, expected, raw_single_permutations)
}

#[test]
#[ignore = "requires converted Go multiproof vectors on stdin"]
fn compressed_multiproofs_match_go_vectors() {
    const MAX_INPUT_BYTES: usize = 1 << 20;
    let mut input = alloc::string::String::new();
    io::stdin()
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_string(&mut input)
        .unwrap();
    assert!(input.len() <= MAX_INPUT_BYTES);
    let corpus = phase3_corpus();
    let mut fixtures = BTreeSet::new();
    let mut members = 0;
    let mut absences = 0;
    let mut bulk_counts = [0; 2];
    for line in input.lines() {
        let fields: Vec<_> = line.split('|').collect();
        let [profile, name, root, count, wire, queries]: [&str; 6] = fields.try_into().unwrap();
        let (index, selected) = match profile {
            "ZMP1" => (0, Profile::Raw),
            "ZMV1" => (1, Profile::ValueCommitted),
            _ => panic!("unknown profile"),
        };
        let count = count.parse::<usize>().unwrap();
        assert_eq!(
            count,
            match name {
                "empty" | "mixed" => 4,
                "last-bit" => 3,
                "phase3" => 930,
                _ => panic!("unknown fixture"),
            }
        );
        assert!(fixtures.insert((profile, name)));
        let trusted: Hash = decode_hex(root).try_into().unwrap();
        let proof = decode_hex(wire);
        let (paths, expected, raw_single) = if name == "phase3" {
            let pins = [
                "37f431d6b4d9606b9dae334a4778dc03e4a9283f1caf6673f994940d10709cd8",
                "1077de4c243e62d4178702e76bea5ac57c0437544bd8dea9b3b87f32f784c8dc",
            ];
            assert_eq!(root, pins[index]);
            assert_eq!(queries, "-");
            phase3_queries(&corpus, count)
        } else {
            let (paths, openings) = queries
                .split(',')
                .map(|entry| {
                    let (path, value) = entry.split_once(':').unwrap();
                    let path: Hash = decode_hex(path).try_into().unwrap();
                    (path, (value != "-").then(|| decode_hex(value)))
                })
                .unzip();
            (paths, openings, 0)
        };
        assert_eq!(paths.len(), count);
        let checked = verify(selected, &trusted, &paths, &proof).unwrap();
        for (got, want) in checked.values.iter().zip(&expected) {
            assert_eq!(*got, want.as_deref(), "{profile} {name}");
            members += usize::from(got.is_some());
            absences += usize::from(got.is_none());
        }

        let mut wrong_root = trusted;
        wrong_root[0] ^= 1;
        assert_eq!(
            verify(selected, &wrong_root, &paths, &proof),
            Err(ProofError::Root)
        );
        assert_eq!(
            verify(selected, &trusted, &paths, &proof[..proof.len() - 1]),
            Err(ProofError::Incomplete)
        );
        let other = if index == 0 {
            Profile::ValueCommitted
        } else {
            Profile::Raw
        };
        assert_eq!(
            verify(other, &trusted, &paths, &proof),
            Err(ProofError::Header)
        );

        let multi = checked.sha3_permutations;
        let single = if name == "phase3" {
            bulk_counts[index] = multi;
            let single = raw_single + count * index;
            assert!(multi < single);
            single
        } else {
            0
        };
        std::println!(
            "R3_COMPRESSED_MULTIPROOF_RUST profile={profile} name={name} queries={count} bytes={} multi_permutations={multi} single_permutations={single}",
            proof.len()
        );
    }
    assert_eq!(fixtures.len(), 8);
    assert_eq!((members, absences), (1866, 16));
    assert_eq!(bulk_counts[1] - bulk_counts[0], 930);
    std::println!(
        "R3_COMPRESSED_MULTIPROOF_RUST vectors={} members={members} absences={absences}",
        fixtures.len()
    );
}
