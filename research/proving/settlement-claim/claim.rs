//! Guest-side encoder for the draft Phase 2 public values.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

pub mod compressed_smt;
pub mod prefix;
pub mod replay_witness;

const TAG: &[u8] = b"zeno:settlement-claim:v1\0";
const FIXED_SIZE: usize = 540;
const ASSET_ENTRY_SIZE: usize = 96;
const MAX_ASSETS: usize = 16;
const MAX_INPUTS: u64 = 64;

#[derive(Clone, Copy)]
pub struct AssetFlow {
    pub asset: [u8; 32],
    pub deposit_credit: [u8; 32],
    pub withdrawal_debit: [u8; 32],
}

pub struct Claim<'a> {
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    pub domain_id: u32,
    pub protocol_version: u16,
    pub outbox_version: u16,
    pub da_mode_version: u16,
    pub batch_id: u64,
    pub submitter: [u8; 20],
    pub program_key: [u8; 32],
    pub verifier_profile: [u8; 32],
    pub verifier_epoch: u64,
    pub start_ordinal: u64,
    pub end_ordinal: u64,
    pub first_global_index: u64,
    pub last_global_index: u64,
    pub start_prefix_hash: [u8; 32],
    pub end_prefix_hash: [u8; 32],
    pub pre_state_root: [u8; 32],
    pub post_state_root: [u8; 32],
    pub input_root: [u8; 32],
    pub receipt_root: [u8; 32],
    pub event_root: [u8; 32],
    pub outbox_root: [u8; 32],
    pub da_hash: [u8; 32],
    pub da_mode: u8,
    pub total_batch_fees: [u8; 32],
    pub total_batch_gas: u64,
    pub asset_flows: &'a [AssetFlow],
}

#[derive(Debug, Eq, PartialEq)]
pub enum EncodeError {
    OrdinalRange,
    GlobalInputRange,
    AssetCount,
    AssetPadding,
    EmptyAssetFlow,
    AssetOrder,
}

impl Claim<'_> {
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let count = self.end_ordinal.checked_sub(self.start_ordinal)
            .filter(|count| (1..=MAX_INPUTS).contains(count))
            .ok_or(EncodeError::OrdinalRange)?;
        let span = self.last_global_index.checked_sub(self.first_global_index)
            .ok_or(EncodeError::GlobalInputRange)?;
        if span < count - 1 || (count == 1 && span != 0) {
            return Err(EncodeError::GlobalInputRange);
        }
        validate_asset_flows(self.asset_flows)?;

        let mut bytes = Vec::with_capacity(FIXED_SIZE + self.asset_flows.len() * ASSET_ENTRY_SIZE);
        bytes.extend_from_slice(TAG);
        bytes.extend_from_slice(&self.chain_id.to_be_bytes());
        bytes.extend_from_slice(&self.genesis_hash);
        bytes.extend_from_slice(&self.domain_id.to_be_bytes());
        bytes.extend_from_slice(&self.protocol_version.to_be_bytes());
        bytes.extend_from_slice(&self.outbox_version.to_be_bytes());
        bytes.extend_from_slice(&self.da_mode_version.to_be_bytes());
        bytes.extend_from_slice(&self.batch_id.to_be_bytes());
        bytes.extend_from_slice(&self.submitter);
        bytes.extend_from_slice(&self.program_key);
        bytes.extend_from_slice(&self.verifier_profile);
        bytes.extend_from_slice(&self.verifier_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.start_ordinal.to_be_bytes());
        bytes.extend_from_slice(&self.end_ordinal.to_be_bytes());
        bytes.extend_from_slice(&self.first_global_index.to_be_bytes());
        bytes.extend_from_slice(&self.last_global_index.to_be_bytes());
        for hash in [
            self.start_prefix_hash, self.end_prefix_hash, self.pre_state_root, self.post_state_root,
            self.input_root, self.receipt_root, self.event_root, self.outbox_root, self.da_hash,
        ] {
            bytes.extend_from_slice(&hash);
        }
        bytes.push(self.da_mode);
        bytes.extend_from_slice(&self.total_batch_fees);
        bytes.extend_from_slice(&self.total_batch_gas.to_be_bytes());
        bytes.extend_from_slice(&(self.asset_flows.len() as u32).to_be_bytes());
        for flow in self.asset_flows {
            bytes.extend_from_slice(&flow.asset);
            bytes.extend_from_slice(&flow.deposit_credit);
            bytes.extend_from_slice(&flow.withdrawal_debit);
        }
        Ok(bytes)
    }
}

fn canonical_asset(asset: &[u8; 32]) -> bool {
    asset[..22] == [0; 22]
}

fn validate_asset_flows(flows: &[AssetFlow]) -> Result<(), EncodeError> {
    if flows.len() > MAX_ASSETS {
        return Err(EncodeError::AssetCount);
    }
    for (index, flow) in flows.iter().enumerate() {
        if !canonical_asset(&flow.asset) {
            return Err(EncodeError::AssetPadding);
        }
        if flow.deposit_credit == [0; 32] && flow.withdrawal_debit == [0; 32] {
            return Err(EncodeError::EmptyAssetFlow);
        }
        if index > 0 && flows[index - 1].asset >= flow.asset {
            return Err(EncodeError::AssetOrder);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
