//! Guest for the paired full-depth and compressed multiproof measurement.
#![no_main]

use sha2::{Digest, Sha256};
use zeno_settlement_claim::compressed_smt::{
    Hash,
    multiproof::{MAX_PATHS, Profile, verify},
};

mod full_depth;

sp1_zkvm::entrypoint!(main);

fn main() {
    let witness = sp1_zkvm::io::read_vec();
    assert!(witness.len() <= 1 << 20, "benchmark input size");
    let (&mode, packet) = witness.split_first().expect("benchmark mode");
    let public = match mode {
        0 => compressed_public_values(packet),
        1 => {
            let checked = full_depth::verify(packet).expect("full-depth sparse frontier");
            public_values(b"ZFV1", checked.root, checked.count, checked.openings())
        }
        _ => panic!("unsupported benchmark mode"),
    };
    sp1_zkvm::io::commit_slice(&public);
}

fn compressed_public_values(witness: &[u8]) -> Hash {
    let (root, rest) = witness.split_first_chunk::<32>().expect("fixture root");
    let (count_bytes, rest) = rest.split_first_chunk::<2>().expect("path count");
    let count = usize::from(u16::from_be_bytes(*count_bytes));
    assert!((1..=MAX_PATHS).contains(&count), "path count bound");

    let (paths, packet) = rest.split_at_checked(count * 32).expect("fixture paths");
    let (paths, _) = paths.as_chunks::<32>();
    let (magic, _) = packet.split_first_chunk::<4>().expect("packet magic");
    let profile = match magic {
        b"ZMP1" => Profile::Raw,
        b"ZMV1" => Profile::ValueCommitted,
        _ => panic!("unsupported compressed multiproof profile"),
    };
    let checked = verify(profile, root, paths, packet).expect("compressed multiproof");
    public_values(magic, root, count_bytes, paths.iter().zip(checked.values))
}

fn public_values<'a>(
    magic: &[u8; 4],
    root: &Hash,
    count_bytes: &[u8; 2],
    openings: impl Iterator<Item = (&'a Hash, Option<&'a [u8]>)>,
) -> Hash {
    let mut digest = Sha256::new();
    digest.update(b"zeno:r3-compressed-multiproof:v1\0");
    digest.update(magic);
    digest.update(root);
    digest.update(count_bytes);
    for (path, value) in openings {
        digest.update(path);
        if let Some(bytes) = value {
            digest.update([1]);
            let length = u16::try_from(bytes.len()).expect("verified value size");
            digest.update(length.to_be_bytes());
            digest.update(bytes);
        } else {
            digest.update([0]);
        }
    }
    digest.finalize().into()
}
