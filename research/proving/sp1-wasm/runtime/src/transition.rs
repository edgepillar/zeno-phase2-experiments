use alloc::{borrow::Cow, collections::BTreeMap, collections::BTreeSet, vec::Vec};
use wasmparser::{ElementItems, Parser, Payload};
use zeno_settlement_claim::prefix::{AdmissionAnchor, AdmissionRecord};

use crate::{
    Exit, MAX_RETURN_DATA, Outcome, Path, ReplayError, State, StateDiff, StateView,
    caps::{Caps, MAX_ASSETS},
    commitments::{ZERO, hash, merkle_root, state_root},
    compiler::Compiler,
    deployment::{self, LifecycleContext},
    effects::{self, MAX_RESULT_MESSAGES, Message},
    gas, run,
    sparse::SparseWitness,
    wire::{
        self, Call, MAX_BUDGET, MAX_CODE, MAX_FRAME, MAX_PAYLOAD, MAX_WITNESS, asset, cut, finish,
        read_u64, sized, take, write_bytes,
    },
};

pub const WITNESS: &[u8] = b"zeno:wasm-transition-witness:v1\0";
pub const SPARSE_WITNESS: &[u8] = b"zeno:wasm-sparse-witness:v1\0";
const PUBLIC: &[u8] = b"zeno:wasm-transition:v1\0";
const SPARSE_PUBLIC: &[u8] = b"zeno:wasm-sparse-transition:v1\0";
pub(crate) const MAX_EXECUTION_RESULT: usize = 32 << 10;
const RESULT_HEADER: usize = 2 + 8 + 64;
const LEAF_OVERHEAD: i64 = 64;
const ADDED_GLOBALS: u32 = 2;
const ADDED_FUNCTIONS: u32 = 6;

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum Status {
    Success = 0,
    Revert = 1,
    OutOfGas = 2,
    RuntimeFault = 3,
    ValidationFailed = 4,
    ResultTooLarge = 5,
    Unauthorized = 6,
    StorageQuotaExceeded = 8,
}

struct Context {
    batch: u64,
    index: u64,
    caller: [u8; 20],
    input_hash: Path,
    contract: Path,
    code_hash: Path,
    budget: u64,
    deposit_asset: Path,
    deposit: Path,
}

struct Settled<'a> {
    status: Status,
    gas: u64,
    abort_code: i32,
    diff: StateDiff,
    events: Vec<&'a [u8]>,
    outbox: Vec<Cow<'a, [u8]>>,
    return_data: &'a [u8],
    claimed: Path,
}

pub(crate) struct Transition<'a> {
    pub(crate) batch: u64,
    pub(crate) index: u64,
    pub(crate) caller: [u8; 20],
    pub(crate) input: &'a [u8],
    pub(crate) code: &'a [u8],
    pub(crate) frame: FrameSource<'a>,
}

pub(crate) enum FrameSource<'a> {
    Fixture(&'a [u8]),
    Admitted {
        chain_id: Path,
        anchor: AdmissionAnchor,
    },
}

pub(crate) struct AppliedTransition {
    pub(crate) post: Path,
    pub(crate) result: Vec<u8>,
    pub(crate) receipt: Vec<u8>,
    pub(crate) deposit: (Path, Path),
    paths: BTreeSet<Path>,
}

impl AppliedTransition {
    pub(crate) fn write(&self, bytes: &mut Vec<u8>) {
        write_bytes(bytes, &self.result);
        write_bytes(bytes, &self.receipt);
        bytes.extend_from_slice(&(self.paths.len() as u32).to_be_bytes());
        for path in &self.paths {
            bytes.extend_from_slice(path);
        }
    }
}

/// Reconstruct a Phase 1 call or deposit transition from a snapshot or sparse state witness.
pub fn replay_transition(witness: &[u8]) -> Result<Vec<u8>, ReplayError> {
    if witness.len() > MAX_WITNESS {
        return Err(ReplayError::Witness);
    }
    let (mut fields, sparse) = if let Some(fields) = witness.strip_prefix(SPARSE_WITNESS) {
        (fields, true)
    } else {
        (
            witness.strip_prefix(WITNESS).ok_or(ReplayError::Witness)?,
            false,
        )
    };
    let transition = Transition {
        batch: read_u64(&mut fields)?,
        index: read_u64(&mut fields)?,
        caller: take(&mut fields)?,
        input: sized(&mut fields, 141 + MAX_PAYLOAD)?,
        code: sized(&mut fields, MAX_CODE)?,
        frame: FrameSource::Fixture(sized(&mut fields, MAX_FRAME)?),
    };
    let (state, proof) = if sparse {
        let (values, proof) = SparseWitness::read(&mut fields, u16::MAX as usize)?;
        if proof.paths.is_empty() {
            return Err(ReplayError::StateWitness);
        }
        (values, Some(proof))
    } else {
        (wire::read_state(&mut fields)?, None)
    };
    let mut caps = Caps::read_fixture(&mut fields)?;
    finish(fields)?;
    let applied = apply(transition, state, proof.as_ref(), &mut caps)?;
    let mut bytes = if sparse { SPARSE_PUBLIC } else { PUBLIC }.to_vec();
    bytes.extend_from_slice(&hash(&[witness]));
    applied.write(&mut bytes);
    Ok(bytes)
}

pub(crate) fn apply(
    transition: Transition<'_>,
    state: State,
    proof: Option<&SparseWitness<'_>>,
    caps: &mut Caps<'_>,
) -> Result<AppliedTransition, ReplayError> {
    let Transition {
        batch,
        index,
        caller,
        input: raw_input,
        code,
        frame,
    } = transition;
    let mut input = raw_input;
    let [kind] = take(&mut input)?;
    cut(&mut input, 32)?; // Source account block hash.
    let contract = take(&mut input)?;
    let budget = read_u64(&mut input)?;
    let deposit_asset = asset(&mut input)?;
    let deposit = take(&mut input)?;
    let payload = match kind {
        0 => sized(&mut input, MAX_PAYLOAD)?,
        1 => &[],
        _ => return Err(ReplayError::Witness),
    };
    finish(input)?;
    if budget > MAX_BUDGET {
        return Err(ReplayError::Witness);
    }
    let view = StateView {
        values: &state,
        proven: proof.map(|witness| witness.paths.as_slice()),
    };

    let code_key = hash(&[&contract, &[0, 1]]);
    let pre_code_key = hash(&[&contract, &[0, 2]]);
    let mut reads = BTreeSet::from([code_key, pre_code_key]);
    let code_leaf = view.get(&code_key)?;
    if view
        .get(&pre_code_key)?
        .is_some_and(|value| value.len() != 32)
    {
        return Err(ReplayError::State);
    }
    let code_hash = match code_leaf {
        Some(value) => value.try_into().map_err(|_| ReplayError::State)?,
        None => ZERO,
    };
    let cx = Context {
        batch,
        index,
        caller,
        input_hash: hash(&[raw_input]),
        contract,
        code_hash,
        budget,
        deposit_asset,
        deposit,
    };

    let outcome = if code_leaf.is_none() {
        if !code.is_empty() || matches!(frame, FrameSource::Fixture(raw) if !raw.is_empty()) {
            return Err(ReplayError::Witness);
        }
        None
    } else {
        if code_hash != hash(&[code]) {
            return Err(ReplayError::Witness);
        }
        let frame = frame.encode(&cx, payload)?;
        let load = load_cost(code)?;
        Some(if let Some(remaining) = budget.checked_sub(load) {
            let mut out = run(Call {
                code,
                frame: &frame,
                budget: remaining,
                contract_id: contract,
                state: view,
            })?;
            out.gas_used += load;
            out
        } else {
            Outcome {
                exit: Exit::OutOfGas,
                gas_used: budget,
                witnessed: BTreeSet::new(),
            }
        })
    };
    let settled = if let Some(out) = &outcome {
        reads.extend(out.witnessed.iter().copied());
        settle(&cx, out, view, caps, &mut reads)?
    } else {
        failure(&cx, Status::ValidationFailed, 0)
    };
    caps.finish()?;
    complete(&cx, settled, state, proof, reads)
}

pub(crate) fn apply_batch(
    transition: Transition<'_>,
    state: State,
    proof: &SparseWitness<'_>,
    caps: &mut Caps<'_>,
    record: AdmissionRecord<'_>,
    chunk: &[u8],
    compiler: &mut Compiler,
) -> Result<AppliedTransition, ReplayError> {
    if transition.input.first().is_some_and(|kind| *kind <= 1) {
        return apply(transition, state, Some(proof), caps);
    }
    let FrameSource::Admitted { chain_id, anchor } = transition.frame else {
        return Err(ReplayError::Witness);
    };
    let view = StateView {
        values: &state,
        proven: Some(&proof.paths),
    };
    let mut reads = BTreeSet::new();
    let effects = deployment::apply(
        LifecycleContext {
            domain: record.domain_id,
            anchor,
            chain_id,
            caller: transition.caller,
            index: transition.index,
            input: transition.input,
            staging: transition.code,
            chunk,
            consumed_deployment: record.consumed_deployment,
        },
        view,
        &mut reads,
        compiler,
    )?;
    caps.finish()?;
    let cx = Context {
        batch: transition.batch,
        index: transition.index,
        caller: transition.caller,
        input_hash: hash(&[transition.input]),
        contract: effects.contract,
        code_hash: effects.code,
        budget: 0,
        deposit_asset: ZERO,
        deposit: ZERO,
    };
    let settled = Settled {
        status: effects.status,
        gas: 0,
        abort_code: 0,
        diff: effects.diff,
        events: Vec::new(),
        outbox: Vec::new(),
        return_data: &effects.return_data,
        claimed: ZERO,
    };
    complete(&cx, settled, state, Some(proof), reads)
}

fn complete(
    cx: &Context,
    mut settled: Settled<'_>,
    mut state: State,
    proof: Option<&SparseWitness<'_>>,
    mut reads: BTreeSet<Path>,
) -> Result<AppliedTransition, ReplayError> {
    let mut body = settled.body();
    if settled.status == Status::Success && RESULT_HEADER + body.len() > MAX_EXECUTION_RESULT {
        settled = failure(cx, Status::ResultTooLarge, settled.gas);
        body = settled.body();
    }
    reads.extend(settled.diff.keys().copied());
    if proof.is_some_and(|proof| proof.paths.iter().ne(reads.iter())) {
        return Err(ReplayError::StateWitness);
    }
    let pre = proof.map_or_else(|| state_root(&state), |proof| proof.pre_root);
    let post = if settled.diff.is_empty() {
        pre
    } else {
        for (path, value) in &settled.diff {
            match value {
                Some(value) => state.insert(*path, value.clone()),
                None => state.remove(path),
            };
        }
        match proof {
            Some(proof) => proof.root(&state)?,
            None => state_root(&state),
        }
    };
    let mut result = 1u16.to_be_bytes().to_vec();
    result.extend_from_slice(&cx.index.to_be_bytes());
    result.extend_from_slice(&pre);
    result.extend_from_slice(&post);
    result.extend_from_slice(&body);
    Ok(AppliedTransition {
        post,
        result,
        receipt: settled.receipt(cx),
        deposit: (cx.deposit_asset, cx.deposit),
        paths: reads,
    })
}

impl<'a> FrameSource<'a> {
    fn encode(self, cx: &Context, payload: &[u8]) -> Result<Cow<'a, [u8]>, ReplayError> {
        let caller = hash(&[b"L1_CALLER:", &cx.caller]);
        match self {
            Self::Fixture(raw) => {
                let frame = wire::frame(raw)?;
                if frame.code_hash != cx.code_hash
                    || frame.contract_id != cx.contract
                    || frame.index != cx.index
                    || frame.caller != caller
                    || frame.asset != cx.deposit_asset
                    || frame.amount != cx.deposit
                    || frame.payload != payload
                {
                    return Err(ReplayError::Witness);
                }
                Ok(Cow::Borrowed(raw))
            }
            Self::Admitted { chain_id, anchor } => {
                let mut frame = Vec::with_capacity(MAX_FRAME - MAX_PAYLOAD + payload.len());
                frame.extend_from_slice(&1u16.to_be_bytes());
                for digest in [chain_id, caller, cx.contract, cx.code_hash] {
                    frame.extend_from_slice(&digest);
                }
                frame.extend_from_slice(&anchor.height.to_be_bytes());
                frame.extend_from_slice(&anchor.unix_time.to_be_bytes());
                frame.extend_from_slice(&anchor.hash);
                frame.extend_from_slice(&cx.index.to_be_bytes());
                frame.extend_from_slice(&cx.deposit_asset);
                frame.extend_from_slice(&cx.deposit);
                write_bytes(&mut frame, payload);
                Ok(Cow::Owned(frame))
            }
        }
    }
}

fn load_cost(code: &[u8]) -> Result<u64, ReplayError> {
    let mut cost = gas::LOAD_CALL
        + gas::LOAD_WITNESSES * gas::WITNESS_KEY
        + gas::LOAD_CODE_WORD * (code.len() as u64).div_ceil(32);
    let mut function_section = false;
    let mut global_section = false;
    for section in Parser::new(0).parse_all(code) {
        match section.map_err(|_| ReplayError::Profile)? {
            Payload::FunctionSection(entries) => {
                let count = entries
                    .count()
                    .checked_sub(ADDED_FUNCTIONS)
                    .ok_or(ReplayError::Profile)?;
                cost += gas::LOAD_FUNCTION * u64::from(count);
                function_section = true;
            }
            Payload::GlobalSection(entries) => {
                let count = entries
                    .count()
                    .checked_sub(ADDED_GLOBALS)
                    .ok_or(ReplayError::Profile)?;
                cost += gas::LOAD_GLOBAL * u64::from(count);
                global_section = true;
            }
            Payload::DataSection(entries) => cost += gas::LOAD_SEGMENT * u64::from(entries.count()),
            Payload::TableSection(entries) => {
                for table in entries {
                    let initial = table.map_err(|_| ReplayError::Profile)?.ty.initial;
                    let count = u32::try_from(initial).map_err(|_| ReplayError::Profile)?;
                    cost += gas::LOAD_TABLE * u64::from(count);
                }
            }
            Payload::ElementSection(entries) => {
                for entry in entries {
                    let ElementItems::Functions(indices) =
                        entry.map_err(|_| ReplayError::Profile)?.items
                    else {
                        return Err(ReplayError::Profile);
                    };
                    cost += gas::LOAD_ELEMENT * u64::from(indices.count());
                }
            }
            _ => {}
        }
    }
    if !(function_section && global_section) {
        return Err(ReplayError::Profile);
    }
    Ok(cost)
}

fn settle<'a>(
    cx: &Context,
    out: &'a Outcome,
    state: StateView<'_>,
    caps: &mut Caps<'_>,
    reads: &mut BTreeSet<Path>,
) -> Result<Settled<'a>, ReplayError> {
    let metered = out.gas_used;
    let blob = match &out.exit {
        Exit::OutOfGas => return Ok(failure(cx, Status::OutOfGas, cx.budget)),
        Exit::Trapped => return Ok(failure(cx, Status::RuntimeFault, metered)),
        Exit::AbortTooLarge | Exit::ResultTooLarge => {
            return Ok(failure(cx, Status::ResultTooLarge, metered));
        }
        Exit::Aborted(code, data) => {
            let mut result = failure(cx, Status::Revert, metered);
            result.abort_code = *code;
            result.return_data = data;
            return Ok(result);
        }
        Exit::Returned(ret, _) if *ret < 0 => {
            let mut result = failure(cx, Status::Revert, metered);
            result.abort_code = ret.wrapping_neg() as i32;
            return Ok(result);
        }
        Exit::Returned(_, blob) => blob,
    };
    let metered = metered + gas::RESULT_WORD * (blob.len() as u64).div_ceil(32);
    if metered > cx.budget {
        return Ok(failure(cx, Status::OutOfGas, cx.budget));
    }
    let Ok(effects) = effects::decode(blob) else {
        return Ok(failure(cx, Status::RuntimeFault, metered));
    };
    if effects.index != cx.index
        || effects
            .events
            .iter()
            .any(|event| event.source != cx.contract)
        || effects
            .messages
            .iter()
            .any(|message| message.source != cx.contract || message.source == ZERO)
    {
        return Ok(failure(cx, Status::RuntimeFault, metered));
    }
    let mut diff = BTreeMap::new();
    for entry in effects.diff {
        if matches!(entry.key, [0, 1..=5]) {
            return Ok(failure(cx, Status::Unauthorized, metered));
        }
        let key = hash(&[&cx.contract, entry.key]);
        if diff.insert(key, entry.value.map(<[u8]>::to_vec)).is_some() {
            return Ok(failure(cx, Status::RuntimeFault, metered));
        }
    }
    if effects.claimed > cx.deposit
        || effects.messages.len() + usize::from(effects.claimed != cx.deposit) > MAX_RESULT_MESSAGES
        || !within_caps(cx, &effects.messages, caps)?
    {
        return Ok(failure(cx, Status::RuntimeFault, metered));
    }

    let mut charge = cost(gas::RETURN, gas::RETURN_WORD, effects.return_data.len());
    for (key, value) in &diff {
        charge += cost(
            gas::DIFF,
            gas::DIFF_WORD,
            value.as_ref().map_or(0, Vec::len),
        );
        if !out.witnessed.contains(key) {
            charge += gas::WITNESS_KEY;
        }
    }
    for event in &effects.events {
        charge += cost(gas::EVENT, gas::EVENT_WORD, event.data_len);
    }
    for message in &effects.messages {
        charge += cost(gas::OUTBOX, gas::OUTBOX_WORD, message.payload_len);
    }
    let mut used = metered + charge;
    if used > cx.budget {
        return Ok(failure(cx, Status::OutOfGas, cx.budget));
    }

    let mut delta = 0;
    for (key, value) in &diff {
        reads.insert(*key);
        delta += leaf_size(value.as_deref()) - leaf_size(state.get(key)?);
    }
    if delta != 0 {
        used += gas::WITNESS_KEY;
        if used > cx.budget {
            return Ok(failure(cx, Status::OutOfGas, cx.budget));
        }
        let quota_key = hash(&[&cx.contract, &[0, 5]]);
        reads.insert(quota_key);
        let Some(updated) = quota(state.get(&quota_key)?, delta)? else {
            return Ok(failure(cx, Status::StorageQuotaExceeded, used));
        };
        diff.insert(quota_key, Some(updated));
    }
    if effects.return_data.len() > MAX_RETURN_DATA as usize {
        return Ok(failure(cx, Status::ResultTooLarge, used));
    }
    let mut outbox: Vec<_> = effects
        .messages
        .iter()
        .map(|message| Cow::Borrowed(message.encoded))
        .collect();
    add_refund(cx, effects.claimed, &mut outbox);
    Ok(Settled {
        status: Status::Success,
        gas: used,
        abort_code: 0,
        diff,
        events: effects
            .events
            .into_iter()
            .map(|event| event.encoded)
            .collect(),
        outbox,
        return_data: effects.return_data,
        claimed: effects.claimed,
    })
}

fn within_caps(
    cx: &Context,
    messages: &[Message<'_>],
    caps: &mut Caps<'_>,
) -> Result<bool, ReplayError> {
    let mut totals = BTreeMap::new();
    let mut overflow = false;
    for (asset, amount) in messages.iter().filter_map(|message| message.withdrawal) {
        let total = totals.entry(asset).or_insert(ZERO);
        let mut carry = 0u16;
        for i in (0..32).rev() {
            let sum = u16::from(total[i]) + u16::from(amount[i]) + carry;
            total[i] = sum as u8;
            carry = sum >> 8;
        }
        overflow |= carry != 0;
    }
    let extra = cx.deposit != ZERO && !totals.contains_key(&cx.deposit_asset);
    if totals.len() + usize::from(extra) > MAX_ASSETS {
        return Ok(false);
    }
    let mut valid = !overflow;
    for (asset, total) in totals {
        valid &= total <= caps.get(&asset)?;
    }
    Ok(valid)
}

fn cost(base: u64, word: u64, bytes: usize) -> u64 {
    base + word * (bytes as u64).div_ceil(32)
}

fn leaf_size(value: Option<&[u8]>) -> i64 {
    value.map_or(0, |present| LEAF_OVERHEAD + present.len() as i64)
}

pub(crate) fn decode_quota(value: Option<&[u8]>) -> Result<(u64, u64), ReplayError> {
    let leaf: [u8; 16] = match value {
        Some(value) => value.try_into().map_err(|_| ReplayError::State)?,
        None => [0; 16],
    };
    let purchased = u64::from_be_bytes(leaf[..8].try_into().expect("quota purchased"));
    let used = u64::from_be_bytes(leaf[8..].try_into().expect("quota used"));
    Ok((purchased, used))
}

pub(crate) fn quota_value(purchased: u64, used: u64) -> Vec<u8> {
    let mut leaf = purchased.to_be_bytes().to_vec();
    leaf.extend_from_slice(&used.to_be_bytes());
    leaf
}

fn quota(value: Option<&[u8]>, delta: i64) -> Result<Option<Vec<u8>>, ReplayError> {
    let (purchased, used) = decode_quota(value)?;
    let next = if delta > 0 {
        let Some(next) = used
            .checked_add(delta as u64)
            .filter(|used| *used <= purchased)
        else {
            return Ok(None);
        };
        next
    } else {
        used.checked_sub(delta.unsigned_abs())
            .ok_or(ReplayError::State)?
    };
    Ok(Some(quota_value(purchased, next)))
}

fn failure(cx: &Context, status: Status, gas: u64) -> Settled<'static> {
    let mut outbox = Vec::new();
    add_refund(cx, ZERO, &mut outbox);
    Settled {
        status,
        gas,
        abort_code: 0,
        diff: BTreeMap::new(),
        events: Vec::new(),
        outbox,
        return_data: &[],
        claimed: ZERO,
    }
}

fn add_refund(cx: &Context, claimed: Path, messages: &mut Vec<Cow<'_, [u8]>>) {
    if cx.deposit == claimed {
        return;
    }
    let mut amount = cx.deposit;
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let difference = i16::from(amount[i]) - i16::from(claimed[i]) - borrow;
        amount[i] = difference as u8;
        borrow = i16::from(difference < 0);
    }
    let mut bytes = ZERO.to_vec();
    bytes.extend_from_slice(&cx.index.to_be_bytes());
    bytes.extend_from_slice(&(messages.len() as u32).to_be_bytes());
    bytes.push(1);
    bytes.extend_from_slice(&cx.caller);
    bytes.extend_from_slice(&cx.deposit_asset);
    bytes.extend_from_slice(&amount);
    write_bytes(&mut bytes, &[]);
    messages.push(Cow::Owned(bytes));
}

impl Settled<'_> {
    fn diff_bytes(&self) -> Vec<u8> {
        let mut bytes = (self.diff.len() as u32).to_be_bytes().to_vec();
        for (key, value) in &self.diff {
            bytes.extend_from_slice(key);
            if let Some(value) = value {
                write_bytes(&mut bytes, value);
            } else {
                bytes.extend_from_slice(&u32::MAX.to_be_bytes());
            }
        }
        bytes
    }

    fn body(&self) -> Vec<u8> {
        let mut bytes = self.diff_bytes();
        bytes.extend_from_slice(&(self.events.len() as u32).to_be_bytes());
        for raw in &self.events {
            bytes.extend_from_slice(raw);
        }
        bytes.extend_from_slice(&(self.outbox.len() as u32).to_be_bytes());
        for raw in &self.outbox {
            bytes.extend_from_slice(raw);
        }
        write_bytes(&mut bytes, self.return_data);
        bytes.extend_from_slice(&self.claimed);
        bytes
    }

    fn receipt(&self, cx: &Context) -> Vec<u8> {
        let mut bytes = 1u16.to_be_bytes().to_vec();
        bytes.extend_from_slice(&cx.index.to_be_bytes());
        bytes.extend_from_slice(&cx.input_hash);
        bytes.extend_from_slice(&cx.batch.to_be_bytes());
        bytes.extend_from_slice(&cx.contract);
        bytes.extend_from_slice(&cx.code_hash);
        bytes.push(self.status as u8);
        bytes.extend_from_slice(&self.gas.to_be_bytes());
        bytes.extend_from_slice(&self.abort_code.to_be_bytes());
        let diff = if self.diff.is_empty() {
            ZERO
        } else {
            hash(&[&self.diff_bytes()])
        };
        let returned = if self.return_data.is_empty() {
            ZERO
        } else {
            hash(&[self.return_data])
        };
        bytes.extend_from_slice(&diff);
        bytes.extend_from_slice(&returned);
        bytes.extend_from_slice(&merkle_root(self.events.iter().copied()));
        bytes.extend_from_slice(&(self.events.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&merkle_root(self.outbox.iter().map(Cow::as_ref)));
        bytes.extend_from_slice(&(self.outbox.len() as u32).to_be_bytes());
        bytes
    }
}
