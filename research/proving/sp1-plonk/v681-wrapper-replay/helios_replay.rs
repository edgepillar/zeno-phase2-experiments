use std::{fs::File, io::Read, path::Path};

use sha2::{Digest, Sha256};

use crate::{execute_guest, helios_inner::{RECEIPT_TAG, verify_helios_update}};

const QUALIFIED_ELF_BYTES: usize = 398_824;
const QUALIFIED_ELF_SHA256: &str = "ef5883017de7e40edae77e4cb976647c2502c0f2dc9b9da643f119d796b390e1";
const WRAPPED_PROOF_BYTES: usize = 964;

struct Fixture {
    policy: [u8; 254],
    frame: Vec<u8>,
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn pinned_fixture(label: &str) -> Fixture {
    let mut matches = include_str!("helios-frames.txt").lines().filter_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        (fields.next() == Some(label)).then_some(fields)
    });
    let mut fields = matches.next().expect("Select a pinned Helios fixture label");
    assert!(matches.next().is_none(), "Duplicate label in pinned fixtures");
    let policy = hex::decode(fields.next().expect("Pinned policy hex"))
        .expect("Decode pinned policy").try_into().expect("Canonical policy length");
    let frame_digest = fields.next().expect("Pinned frame SHA-256");
    let frame = hex::decode(fields.next().expect("Pinned public frame hex"))
        .expect("Decode pinned public frame");
    assert!(fields.next().is_none(), "Unexpected fixture field");
    assert_eq!(digest(&frame), frame_digest, "Pinned public frame SHA-256");
    Fixture { policy, frame }
}

fn expected_receipt(fixture: &Fixture) -> Vec<u8> {
    let policy_digest = Sha256::digest(fixture.policy);
    [RECEIPT_TAG.as_slice(), policy_digest.as_slice(), &fixture.frame].concat()
}

fn read_fixed(path: &Path, expected_bytes: usize) -> Vec<u8> {
    assert!(std::fs::symlink_metadata(path).expect("Read replay input metadata").is_file(),
            "Replay input must be a regular file");
    let file = File::open(path).expect("Open replay input");
    let mut bytes = Vec::new();
    file.take(expected_bytes as u64 + 1).read_to_end(&mut bytes).expect("Read replay input");
    assert_eq!(bytes.len(), expected_bytes, "Unexpected replay input length");
    bytes
}

pub fn run(label: &str, proof_path: &Path, elf_path: &Path) {
    let fixture = pinned_fixture(label);
    let guest = read_fixed(elf_path, QUALIFIED_ELF_BYTES);
    assert_eq!(digest(&guest), QUALIFIED_ELF_SHA256, "Qualified verifier guest ELF SHA-256");
    let proof = read_fixed(proof_path, WRAPPED_PROOF_BYTES);

    // Authenticate the proof on the host before passing the same three inputs to SP1.
    let policy_digest = verify_helios_update(&proof, &fixture.frame, &fixture.policy)
        .expect("Authenticate the released Helios fixture on the host");
    assert_eq!(hex::encode(policy_digest), digest(&fixture.policy));
    let (clock, observed) = execute_guest(guest, &[&fixture.policy, &proof, &fixture.frame]);
    assert_eq!(observed, expected_receipt(&fixture), "Verifier guest must emit the exact ZHR1 receipt");
    println!("R7_HELIOS_REPLAY fixture={label} proof_sha256={} frame_sha256={} policy_sha256={} receipt_sha256={} receipt_bytes={} guest_exit=0 clock_units={clock}",
             digest(&proof), digest(&fixture.frame), digest(&fixture.policy), digest(&observed), observed.len());
}

#[cfg(test)]
mod tests {
    use super::{digest, expected_receipt, pinned_fixture};

    #[test]
    fn constructs_the_expected_receipt_for_each_retained_fixture() {
        let vectors = [
            ("current/execution-header", 721, "35383fa4de567688cc764a9e3ad6f07e49e881f9727fa0d325f5412a429ba7d5"),
            ("current/light-client", 657, "f509afaea6ea695f8ef0efc159e6bb10b02db6a5d09a560fd6ee7d47bc51c0b1"),
            ("transition/execution-header", 721, "687cd418af1e4deb26767447a49d1e2dbed28a2604d12fe4e42414527c20301d"),
            ("transition/light-client", 657, "4ab0bb32ce529871058372fd7285cf6086034df3f4c53de1aa90102bfb054293"),
        ];
        for (label, size, expected_digest) in vectors {
            let receipt = expected_receipt(&pinned_fixture(label));
            assert_eq!(receipt.len(), size);
            assert_eq!(digest(&receipt), expected_digest);
            println!("R7_EXPECTED_RECEIPT {label} {size} {expected_digest}");
        }
    }

    #[test]
    #[should_panic(expected = "Select a pinned Helios fixture label")]
    fn requires_a_release_fixture_label() {
        pinned_fixture("unknown-fixture");
    }
}
