//! Draft admission record and authenticated prefix replay.

use alloc::vec::Vec;
use sha3::{Digest, Sha3_256};

use super::{AssetFlow, Claim, MAX_ASSETS, MAX_INPUTS, canonical_asset, validate_asset_flows};

const GENESIS_TAG: &[u8] = b"zeno:input-prefix:genesis:v1\0";
const LINK_TAG: &[u8] = b"zeno:input-prefix:link:v1\0";
const RECORD_SIZE: usize = 164;
pub(crate) const CONSUMED_STAGE_FLAG: u32 = 1 << 31;
const INPUT_HEADER_SIZE: usize = 1 + 32;
const DEPOSIT_INPUT_SIZE: usize = INPUT_HEADER_SIZE + 32 + 8 + 32 + 32;
const MAX_CALL_PAYLOAD: usize = 8 << 10;
const MAX_METADATA: usize = 256;
const MAX_INPUT_GAS: u64 = 100_000_000;

#[derive(Clone, Copy)]
pub struct AdmissionAnchor {
    pub version: u64,
    pub height: u64,
    pub unix_time: u64,
    pub hash: [u8; 32],
    pub state_root: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct AdmissionRecord<'a> {
    pub domain_id: u32,
    pub ordinal: u64,
    pub global_index: u64,
    pub sender: [u8; 20],
    pub anchor: AdmissionAnchor,
    pub developer_fee: [u8; 32],
    pub input: &'a [u8],
    pub consumed_deployment: Option<[u8; 32]>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum PrefixError {
    Anchor,
    InputSequence,
    InputFraming,
    DeploymentCommitment,
    DepositFields,
    InputGas,
    Ordinal,
    GlobalOrder,
    Interval,
    Endpoint,
    FeeOverflow,
    DepositOverflow,
    AssetLimit,
    ClaimInputs,
    ClaimDeposits,
}

#[derive(Default)]
struct InputEffects {
    asset: [u8; 32],
    deposit: [u8; 32],
    gas: u64,
}

impl AdmissionRecord<'_> {
    pub fn encode(&self) -> Result<Vec<u8>, PrefixError> {
        self.effects()?;
        let mut bytes = Vec::with_capacity(RECORD_SIZE + self.input.len());
        bytes.extend_from_slice(&self.header());
        bytes.extend_from_slice(self.input);
        if let Some(deployment) = self.consumed_deployment {
            bytes.extend_from_slice(&deployment);
        }
        Ok(bytes)
    }

    fn header(&self) -> [u8; RECORD_SIZE] {
        let mut out = [0; RECORD_SIZE];
        out[0..4].copy_from_slice(&self.domain_id.to_be_bytes());
        out[4..12].copy_from_slice(&self.ordinal.to_be_bytes());
        out[12..20].copy_from_slice(&self.global_index.to_be_bytes());
        out[20..40].copy_from_slice(&self.sender);
        out[40..48].copy_from_slice(&self.anchor.version.to_be_bytes());
        out[48..56].copy_from_slice(&self.anchor.height.to_be_bytes());
        out[56..64].copy_from_slice(&self.anchor.unix_time.to_be_bytes());
        out[64..96].copy_from_slice(&self.anchor.hash);
        out[96..128].copy_from_slice(&self.anchor.state_root);
        out[128..160].copy_from_slice(&self.developer_fee);
        let mut length = self.input.len() as u32;
        if self.consumed_deployment.is_some() {
            length |= CONSUMED_STAGE_FLAG;
        }
        out[160..164].copy_from_slice(&length.to_be_bytes());
        out
    }

    fn effects(&self) -> Result<InputEffects, PrefixError> {
        if self.anchor.version < 3 || self.anchor.height == 0 {
            return Err(PrefixError::Anchor);
        }
        if self.ordinal == u64::MAX || self.global_index == u64::MAX {
            return Err(PrefixError::InputSequence);
        }
        let input = self.input;
        if input.len() < INPUT_HEADER_SIZE {
            return Err(PrefixError::InputFraming);
        }
        let framed = match input[0] {
            0 => bounded_tail(input, DEPOSIT_INPUT_SIZE, MAX_CALL_PAYLOAD),
            1 => input.len() == DEPOSIT_INPUT_SIZE,
            2 => bounded_tail(input, INPUT_HEADER_SIZE + 32 + 32 + 8 + 4, MAX_METADATA),
            3 => input.len() == INPUT_HEADER_SIZE + 32 + 4 + 32,
            4 => input.len() == INPUT_HEADER_SIZE + 32,
            5 => input.len() == INPUT_HEADER_SIZE + 32 + 32,
            6 => input.len() == INPUT_HEADER_SIZE + 32 + 20,
            7 => input.len() == INPUT_HEADER_SIZE + 32 + 8 && input[INPUT_HEADER_SIZE + 32..] != [0; 8],
            _ => false,
        };
        if !framed {
            return Err(PrefixError::InputFraming);
        }
        if let Some(deployment) = self.consumed_deployment
            && (deployment == [0; 32] || !matches!(input[0], 4 | 5))
        {
            return Err(PrefixError::DeploymentCommitment);
        }
        if input[0] > 1 {
            return Ok(InputEffects::default());
        }
        let offset = INPUT_HEADER_SIZE + 32;
        let mut effects = InputEffects::default();
        let mut gas = [0; 8];
        gas.copy_from_slice(&input[offset..offset + 8]);
        effects.gas = u64::from_be_bytes(gas);
        effects.asset.copy_from_slice(&input[offset + 8..offset + 40]);
        effects.deposit.copy_from_slice(&input[offset + 40..DEPOSIT_INPUT_SIZE]);
        if !canonical_asset(&effects.asset) || (effects.deposit == [0; 32] && effects.asset != [0; 32]) {
            return Err(PrefixError::DepositFields);
        }
        if effects.gas > MAX_INPUT_GAS {
            return Err(PrefixError::InputGas);
        }
        Ok(effects)
    }
}

fn bounded_tail(input: &[u8], offset: usize, limit: usize) -> bool {
    if input.len() < offset + 4 || input.len() > offset + 4 + limit {
        return false;
    }
    let mut size = [0; 4];
    size.copy_from_slice(&input[offset..offset + 4]);
    u32::from_be_bytes(size) as usize == input.len() - offset - 4
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Endpoint {
    pub ordinal: u64,
    pub hash: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct InputPrefix {
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    pub domain_id: u32,
    pub endpoint: Endpoint,
    pub last_global_index: u64,
}

impl InputPrefix {
    pub fn new(chain_id: u64, genesis_hash: [u8; 32], domain_id: u32) -> Self {
        let mut hash = Sha3_256::new();
        hash.update(GENESIS_TAG);
        hash.update(chain_id.to_be_bytes());
        hash.update(genesis_hash);
        hash.update(domain_id.to_be_bytes());
        Self {
            chain_id,
            genesis_hash,
            domain_id,
            endpoint: Endpoint { ordinal: 0, hash: hash.finalize().into() },
            last_global_index: 0,
        }
    }

    pub fn append(self, record: &AdmissionRecord<'_>) -> Result<Self, PrefixError> {
        let (next, _) = self.append_input(record)?;
        Ok(next)
    }

    fn append_input(mut self, record: &AdmissionRecord<'_>) -> Result<(Self, InputEffects), PrefixError> {
        if record.domain_id != self.domain_id || record.ordinal != self.endpoint.ordinal {
            return Err(PrefixError::Ordinal);
        }
        if self.endpoint.ordinal > 0 && record.global_index <= self.last_global_index {
            return Err(PrefixError::GlobalOrder);
        }
        let effects = record.effects()?;
        let mut hash = Sha3_256::new();
        hash.update(LINK_TAG);
        hash.update(self.endpoint.hash);
        hash.update(record.header());
        hash.update(record.input);
        if let Some(deployment) = record.consumed_deployment {
            hash.update(deployment);
        }
        self.endpoint = Endpoint { ordinal: record.ordinal + 1, hash: hash.finalize().into() };
        self.last_global_index = record.global_index;
        Ok((self, effects))
    }
}

pub struct InputSummary {
    pub start: InputPrefix,
    pub end: InputPrefix,
    pub first_global_index: u64,
    pub input_root: [u8; 32],
    pub total_fees: [u8; 32],
    pub authorized_gas: u64,
    pub deposits: Vec<AssetFlow>,
}

pub fn replay_inputs(start: InputPrefix, endpoint: Endpoint, records: &[AdmissionRecord<'_>]) -> Result<InputSummary, PrefixError> {
    if records.is_empty() || records.len() > MAX_INPUTS as usize ||
        endpoint.ordinal.checked_sub(start.endpoint.ordinal) != Some(records.len() as u64)
    {
        return Err(PrefixError::Interval);
    }
    let mut summary = InputSummary {
        start,
        end: start,
        first_global_index: records[0].global_index,
        input_root: [0; 32],
        total_fees: [0; 32],
        authorized_gas: 0,
        deposits: Vec::new(),
    };
    for record in records {
        let (next, effects) = summary.end.append_input(record)?;
        summary.end = next;
        summary.total_fees = add_u256(&summary.total_fees, &record.developer_fee)
            .ok_or(PrefixError::FeeOverflow)?;
        summary.authorized_gas += effects.gas;
        if effects.deposit != [0; 32] {
            summary.add_deposit(effects)?;
        }
    }
    if summary.end.endpoint != endpoint {
        return Err(PrefixError::Endpoint);
    }
    summary.input_root = input_root(records);
    Ok(summary)
}

fn input_root(records: &[AdmissionRecord<'_>]) -> [u8; 32] {
    let mut leaves = [[0; 32]; MAX_INPUTS as usize];
    let mut width = records.len();
    for (leaf, record) in leaves.iter_mut().zip(records) {
        let mut hash = Sha3_256::new();
        hash.update([0]);
        hash.update(record.input);
        *leaf = hash.finalize().into();
    }
    while width > 1 {
        for index in (0..width).step_by(2) {
            leaves[index / 2] = if index + 1 == width {
                leaves[index]
            } else {
                let mut hash = Sha3_256::new();
                hash.update([1]);
                hash.update(leaves[index]);
                hash.update(leaves[index + 1]);
                hash.finalize().into()
            };
        }
        width = width.div_ceil(2);
    }
    leaves[0]
}

impl InputSummary {
    fn add_deposit(&mut self, effects: InputEffects) -> Result<(), PrefixError> {
        match self.deposits.binary_search_by_key(&effects.asset, |flow| flow.asset) {
            Ok(index) => {
                let credit = &mut self.deposits[index].deposit_credit;
                *credit = add_u256(credit, &effects.deposit).ok_or(PrefixError::DepositOverflow)?;
            }
            Err(index) => {
                if self.deposits.len() == MAX_ASSETS {
                    return Err(PrefixError::AssetLimit);
                }
                self.deposits.insert(index, AssetFlow {
                    asset: effects.asset,
                    deposit_credit: effects.deposit,
                    withdrawal_debit: [0; 32],
                });
            }
        }
        Ok(())
    }

    pub fn check_claim_inputs(&self, claim: &Claim<'_>) -> Result<(), PrefixError> {
        if claim.chain_id != self.start.chain_id || claim.genesis_hash != self.start.genesis_hash ||
            claim.domain_id != self.start.domain_id ||
            claim.start_ordinal != self.start.endpoint.ordinal || claim.start_prefix_hash != self.start.endpoint.hash ||
            claim.end_ordinal != self.end.endpoint.ordinal || claim.end_prefix_hash != self.end.endpoint.hash ||
            claim.first_global_index != self.first_global_index || claim.last_global_index != self.end.last_global_index ||
            claim.input_root != self.input_root ||
            claim.total_batch_fees != self.total_fees || claim.total_batch_gas < self.authorized_gas
        {
            return Err(PrefixError::ClaimInputs);
        }
        validate_asset_flows(claim.asset_flows).map_err(|_| PrefixError::ClaimDeposits)?;
        let credits = claim.asset_flows.iter().filter(|flow| flow.deposit_credit != [0; 32]);
        if !credits.map(|flow| (flow.asset, flow.deposit_credit))
            .eq(self.deposits.iter().map(|flow| (flow.asset, flow.deposit_credit)))
        {
            return Err(PrefixError::ClaimDeposits);
        }
        Ok(())
    }
}

/// Add canonical big-endian amounts and reject overflow.
pub fn add_u256(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let mut total = [0; 32];
    let mut carry = 0u16;
    for index in (0..32).rev() {
        let sum = u16::from(a[index]) + u16::from(b[index]) + carry;
        total[index] = sum as u8;
        carry = sum >> 8;
    }
    (carry == 0).then_some(total)
}
