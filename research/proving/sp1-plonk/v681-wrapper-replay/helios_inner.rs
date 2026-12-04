use sp1_verifier::{PLONK_VK_BYTES, PlonkVerifier, VK_ROOT_BYTES, hash_public_inputs, sha256_hash};

pub const RECEIPT_TAG: &[u8; 4] = b"ZHR1";
const POLICY_BYTES: usize = 254;
const FRAME_HEADER_BYTES: usize = 141;
const WORD_BYTES: usize = 32;
const STORAGE_BYTES: usize = 3 * WORD_BYTES;
const MAX_FRAME_BYTES: usize = 2076;
const PROOF_HEADER_BYTES: usize = 100;
const WRAPPED_PROOF_BYTES: usize = 964;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Policy,
    Proof,
    Journal,
    Checkpoint,
    Slot,
}

struct Policy<'a> {
    mode: u8,
    program: [u8; 32],
    profile: &'a [u8],
    previous_slot: u64,
    previous_beacon_root: &'a [u8],
    previous_committee: &'a [u8],
    earliest: u64,
    latest: u64,
    max_storage_slots: usize,
}

fn parse_policy(bytes: &[u8]) -> Result<Policy<'_>, Error> {
    if bytes.len() != POLICY_BYTES || &bytes[..4] != b"ZHI1" || bytes[4] > 1 {
        return Err(Error::Policy);
    }
    let mode = bytes[4];
    let max_storage_slots = usize::from(bytes[253]);
    let max = if mode == 0 { 16 } else { 15 };
    let program = bytes[5..37].try_into().expect("Fixed-width program key");
    let earliest = u64::from_be_bytes(bytes[237..245].try_into().expect("Fixed-width earliest slot"));
    let latest = u64::from_be_bytes(bytes[245..253].try_into().expect("Fixed-width latest slot"));
    if earliest > latest || max_storage_slots > max || program == [0; 32] {
        return Err(Error::Policy);
    }
    Ok(Policy {
        mode, program, profile: &bytes[37..165],
        previous_slot: u64::from_be_bytes(bytes[165..173].try_into().expect("Fixed-width start slot")),
        previous_beacon_root: &bytes[173..205],
        previous_committee: &bytes[205..237],
        earliest, latest, max_storage_slots,
    })
}

fn word_u64(word: &[u8]) -> Result<u64, Error> {
    if word[..24] != [0; 24] {
        return Err(Error::Journal);
    }
    Ok(u64::from_be_bytes(word[24..].try_into().expect("Fixed-width ABI word")))
}

pub fn verify_sha256_wrapper(proof: &[u8], public_values: &[u8], program: [u8; 32])
    -> Result<[[u8; 32]; 5], Error>
{
    if proof.len() != WRAPPED_PROOF_BYTES {
        return Err(Error::Proof);
    }
    let key = *PLONK_VK_BYTES;
    let exit = proof[4..36].try_into().expect("Fixed-width exit code");
    let root = proof[36..68].try_into().expect("Fixed-width recursion root");
    let nonce = proof[68..PROOF_HEADER_BYTES].try_into().expect("Fixed-width nonce");
    if proof[..4] != sha256_hash(key)[..4] || exit != [0; 32] || root != *VK_ROOT_BYTES {
        return Err(Error::Proof);
    }
    let words = [program, hash_public_inputs(public_values), exit, root, nonce];
    PlonkVerifier::verify_gnark_proof(&proof[PROOF_HEADER_BYTES..], &words, key)
        .map_err(|_| Error::Proof)?;
    Ok(words)
}

fn check_frame(frame: &[u8], policy: &Policy) -> Result<(), Error> {
    let fields = if policy.mode == 0 { 10 } else { 12 };
    let storage_start = (fields + 2) * WORD_BYTES;
    if frame.len() < FRAME_HEADER_BYTES + storage_start || frame.len() > MAX_FRAME_BYTES
        || &frame[..4] != b"ZHP1" || frame[4] != policy.mode || &frame[5..133] != policy.profile
    {
        return Err(Error::Journal);
    }
    let verification = u64::from_be_bytes(frame[133..141].try_into().expect("Fixed-width verification slot"));
    if verification < policy.earliest || verification > policy.latest {
        return Err(Error::Slot);
    }
    let abi = &frame[FRAME_HEADER_BYTES..];
    let word = |index: usize| &abi[(index + 1) * WORD_BYTES..(index + 2) * WORD_BYTES];
    if word_u64(&abi[..WORD_BYTES])? != WORD_BYTES as u64
        || word_u64(word(fields - 1))? != (fields * WORD_BYTES) as u64
    {
        return Err(Error::Journal);
    }
    let storage_count = word_u64(word(fields))?;
    if storage_count > policy.max_storage_slots as u64
        || abi.len() != storage_start + storage_count as usize * STORAGE_BYTES
    {
        return Err(Error::Journal);
    }
    let previous = word_u64(word(1))?;
    let finalized = word_u64(word(3))?;
    word_u64(word(6))?;
    if previous != policy.previous_slot || word(0) != policy.previous_beacon_root
        || word(2) != policy.previous_committee
    {
        return Err(Error::Checkpoint);
    }
    if finalized <= previous || finalized % 32 != 0 || finalized > verification {
        return Err(Error::Slot);
    }
    for storage in abi[storage_start..].chunks_exact(STORAGE_BYTES) {
        if storage[64..76] != [0; 12] {
            return Err(Error::Journal);
        }
    }
    Ok(())
}

/// The consumer matches the returned digest to the exact authenticated policy.
#[allow(dead_code)]
pub fn verify_helios_update(proof: &[u8], frame: &[u8], policy: &[u8]) -> Result<[u8; 32], Error> {
    let selected = parse_policy(policy)?;
    check_frame(frame, &selected)?;
    verify_sha256_wrapper(proof, frame, selected.program)?;
    Ok(sha256_hash(policy))
}

#[cfg(test)]
mod tests {
    use super::{Error, check_frame, parse_policy};
    use sp1_verifier::sha256_hash;

    fn frames() -> impl Iterator<Item = (Vec<u8>, Vec<u8>)> {
        include_str!("helios-frames.txt").lines().map(|line| {
            let columns: Vec<_> = line.split_ascii_whitespace().collect();
            assert_eq!(columns.len(), 4);
            let policy = hex::decode(columns[1]).unwrap();
            let frame = hex::decode(columns[3]).unwrap();
            assert_eq!(hex::encode(sha256_hash(&frame)), columns[2]);
            (policy, frame)
        })
    }

    #[test]
    fn reads_all_four_source_profile_frames_under_their_pinned_policies() {
        let mut count = 0;
        for (policy, frame) in frames() {
            let selected = parse_policy(&policy).unwrap();
            assert_eq!(check_frame(&frame, &selected), Ok(()));
            count += 1;
        }
        assert_eq!(count, 4);
        println!("R7_FROZEN_FRAME_COUNT {count}");
    }

    #[test]
    fn requires_the_checkpoint_and_window_of_the_selected_policy() {
        let rows: Vec<_> = frames().collect();
        let (policy, frame) = &rows[0];
        let (alternate, _) = &rows[2];
        let mut later = policy.to_vec();
        later[237..245].copy_from_slice(&380_600u64.to_be_bytes());
        later[245..253].copy_from_slice(&380_700u64.to_be_bytes());
        assert_eq!(check_frame(frame, &parse_policy(&later).unwrap()), Err(Error::Slot));
        let mut earlier_checkpoint = policy.to_vec();
        earlier_checkpoint[165..237].copy_from_slice(&alternate[165..237]);
        assert_eq!(check_frame(frame, &parse_policy(&earlier_checkpoint).unwrap()), Err(Error::Checkpoint));
    }
}
