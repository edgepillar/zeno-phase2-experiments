//! Admission-only SP1 experiment with a distinct public-values domain.

use alloc::vec::Vec;

use crate::prefix::{
    AdmissionAnchor, AdmissionRecord, CONSUMED_STAGE_FLAG, Endpoint, InputPrefix, InputSummary,
    PrefixError, replay_inputs,
};
use crate::{Claim, EncodeError, MAX_INPUTS};

const WITNESS_TAG: &[u8] = b"zeno:admission-witness:v1\0";
const PUBLIC_TAG: &[u8] = b"zeno:admission-replay:v1\0";

#[derive(Debug, Eq, PartialEq)]
pub enum WitnessError {
    Framing,
    Prefix(PrefixError),
    Claim(EncodeError),
}

/// Reconstruct an admission-only statement from canonical witness bytes.
/// The verifier supplies trusted range endpoints through its own reconstruction.
pub fn replay_public_values(witness: &[u8]) -> Result<Vec<u8>, WitnessError> {
    let (summary, _) = replay_admissions(witness)?;
    encode_public_values(&summary)
}

/// Decode the committed records used by the execution guest and verify their prefix.
pub fn replay_admissions(
    witness: &[u8],
) -> Result<(InputSummary, Vec<AdmissionRecord<'_>>), WitnessError> {
    let mut data = witness
        .strip_prefix(WITNESS_TAG)
        .ok_or(WitnessError::Framing)?;
    let chain_id = u64::from_be_bytes(take(&mut data)?);
    let genesis_hash = take(&mut data)?;
    let domain_id = u32::from_be_bytes(take(&mut data)?);
    let start = InputPrefix {
        chain_id,
        genesis_hash,
        domain_id,
        endpoint: read_endpoint(&mut data)?,
        last_global_index: u64::from_be_bytes(take(&mut data)?),
    };
    let end = read_endpoint(&mut data)?;
    let count = end
        .ordinal
        .checked_sub(start.endpoint.ordinal)
        .filter(|count| (1..=MAX_INPUTS).contains(count))
        .ok_or(WitnessError::Framing)?;
    if start.endpoint.ordinal == 0 {
        let initial = InputPrefix::new(chain_id, genesis_hash, domain_id);
        if start.endpoint != initial.endpoint || start.last_global_index != 0 {
            return Err(WitnessError::Framing);
        }
    }

    let mut records = Vec::with_capacity(count as usize);
    for _ in 0..count {
        records.push(read_record(&mut data)?);
    }
    if !data.is_empty() {
        return Err(WitnessError::Framing);
    }
    let summary = replay_inputs(start, end, &records).map_err(WitnessError::Prefix)?;
    Ok((summary, records))
}

pub fn encode_public_values(summary: &InputSummary) -> Result<Vec<u8>, WitnessError> {
    let start = summary.start;
    let end = summary.end.endpoint;
    let claim = Claim {
        chain_id: start.chain_id,
        genesis_hash: start.genesis_hash,
        domain_id: start.domain_id,
        protocol_version: 0,
        outbox_version: 0,
        da_mode_version: 0,
        batch_id: 0,
        submitter: [0; 20],
        program_key: [0; 32],
        verifier_profile: [0; 32],
        verifier_epoch: 0,
        start_ordinal: start.endpoint.ordinal,
        end_ordinal: end.ordinal,
        first_global_index: summary.first_global_index,
        last_global_index: summary.end.last_global_index,
        start_prefix_hash: start.endpoint.hash,
        end_prefix_hash: end.hash,
        pre_state_root: [0; 32],
        post_state_root: [0; 32],
        input_root: summary.input_root,
        receipt_root: [0; 32],
        event_root: [0; 32],
        outbox_root: [0; 32],
        da_hash: [0; 32],
        da_mode: 0,
        total_batch_fees: summary.total_fees,
        total_batch_gas: summary.authorized_gas,
        asset_flows: &summary.deposits,
    };
    let mut output = PUBLIC_TAG.to_vec();
    output.extend_from_slice(&claim.encode().map_err(WitnessError::Claim)?);
    Ok(output)
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], WitnessError> {
    let (value, rest) = bytes.split_first_chunk().ok_or(WitnessError::Framing)?;
    *bytes = rest;
    Ok(*value)
}

fn read_endpoint(bytes: &mut &[u8]) -> Result<Endpoint, WitnessError> {
    Ok(Endpoint {
        ordinal: u64::from_be_bytes(take(bytes)?),
        hash: take(bytes)?,
    })
}

fn read_record<'a>(bytes: &mut &'a [u8]) -> Result<AdmissionRecord<'a>, WitnessError> {
    let domain_id = u32::from_be_bytes(take(bytes)?);
    let ordinal = u64::from_be_bytes(take(bytes)?);
    let global_index = u64::from_be_bytes(take(bytes)?);
    let sender = take(bytes)?;
    let anchor = AdmissionAnchor {
        version: u64::from_be_bytes(take(bytes)?),
        height: u64::from_be_bytes(take(bytes)?),
        unix_time: u64::from_be_bytes(take(bytes)?),
        hash: take(bytes)?,
        state_root: take(bytes)?,
    };
    let developer_fee = take(bytes)?;
    let length = u32::from_be_bytes(take(bytes)?);
    let input_len = (length & !CONSUMED_STAGE_FLAG) as usize;
    let (input, rest) = bytes
        .split_at_checked(input_len)
        .ok_or(WitnessError::Framing)?;
    *bytes = rest;
    let consumed_deployment = if length & CONSUMED_STAGE_FLAG != 0 {
        Some(take(bytes)?)
    } else {
        None
    };
    Ok(AdmissionRecord {
        domain_id,
        ordinal,
        global_index,
        sender,
        anchor,
        developer_fee,
        input,
        consumed_deployment,
    })
}
