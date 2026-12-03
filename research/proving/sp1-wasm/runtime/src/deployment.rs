use alloc::{collections::BTreeSet, vec, vec::Vec};
use zeno_settlement_claim::prefix::AdmissionAnchor;

use crate::{
    Path, ReplayError, StateView,
    commitments::{ZERO, hash, settlement_path},
    compiler::Compiler,
    sparse::SparseWitness,
    transition::{Status, decode_quota, quota_value},
    wire::{cut, finish, read_u32, read_u64, sized, take},
};

const START: u8 = 2;
const CHUNK: u8 = 3;
const FINALIZE: u8 = 4;
const UPGRADE: u8 = 5;
const TRANSFER: u8 = 6;
const BUY_STORAGE: u8 = 7;

pub(crate) const CHUNK_BYTES: usize = 15 << 10;
const MAX_CHUNKS: usize = 18;
const MAX_SOURCE: usize = 256 << 10;
const MAX_METADATA: usize = 256;
const EXPIRY: u64 = 2880;

const CODE: [u8; 2] = [0, 1];
const PRE_CODE: [u8; 2] = [0, 2];
const POLICY: [u8; 2] = [0, 3];
const OWNER: [u8; 2] = [0, 4];
const QUOTA: [u8; 2] = [0, 5];

pub(crate) struct LifecycleContext<'a> {
    pub(crate) domain: u32,
    pub(crate) anchor: AdmissionAnchor,
    pub(crate) chain_id: Path,
    pub(crate) caller: [u8; 20],
    pub(crate) index: u64,
    pub(crate) input: &'a [u8],
    pub(crate) staging: &'a [u8],
    pub(crate) chunk: &'a [u8],
    pub(crate) consumed_deployment: Option<Path>,
}

pub(crate) struct Effects {
    pub(crate) contract: Path,
    pub(crate) code: Path,
    pub(crate) status: Status,
    pub(crate) diff: crate::StateDiff,
    pub(crate) return_data: Vec<u8>,
}

impl Effects {
    fn status(status: Status, contract: Path, code: Path) -> Self {
        Self {
            contract,
            code,
            status,
            diff: crate::StateDiff::new(),
            return_data: Vec::new(),
        }
    }

    fn write(&mut self, key: &[u8], value: Option<Vec<u8>>) {
        self.diff.insert(hash(&[&self.contract, key]), value);
    }
}

pub(crate) fn apply(
    cx: LifecycleContext<'_>,
    state: StateView<'_>,
    reads: &mut BTreeSet<Path>,
    compiler: &mut Compiler,
) -> Result<Effects, ReplayError> {
    let mut input = cx.input;
    let [kind] = take(&mut input)?;
    cut(&mut input, 32)?;
    if (kind != CHUNK && !cx.chunk.is_empty())
        || (!matches!(kind, FINALIZE | UPGRADE) && !cx.staging.is_empty())
    {
        return Err(ReplayError::DeploymentWitness);
    }

    let effects = match kind {
        START => start(&mut input)?,
        CHUNK => chunk(&mut input, cx.chunk)?,
        FINALIZE => finalize(&cx, take(&mut input)?, compiler)?,
        UPGRADE | TRANSFER | BUY_STORAGE => {
            let target = take(&mut input)?;
            let mut contract = ContractState {
                target,
                state,
                reads,
            };
            let code = contract.get(&CODE)?;
            match kind {
                UPGRADE => upgrade(&cx, &mut contract, code, take(&mut input)?, compiler)?,
                TRANSFER => transfer(&cx, &mut contract, code, take(&mut input)?)?,
                _ => buy_storage(&mut contract, code, read_u64(&mut input)?)?,
            }
        }
        _ => return Err(ReplayError::Witness),
    };
    finish(input)?;
    Ok(effects)
}

fn start(input: &mut &[u8]) -> Result<Effects, ReplayError> {
    cut(input, 32)?; // Code hash, committed by admission.
    let metadata_hash = take::<32>(input)?;
    let size = read_u64(input)?;
    let count = read_u32(input)? as usize;
    let metadata = sized(input, MAX_METADATA)?;
    if hash(&[metadata]) != metadata_hash || !valid_shape(size, count) {
        return Err(ReplayError::DeploymentWitness);
    }
    Ok(Effects::status(Status::Success, ZERO, ZERO))
}

fn chunk(input: &mut &[u8], bytes: &[u8]) -> Result<Effects, ReplayError> {
    cut(input, 32)?; // Code hash, committed by admission.
    let index = read_u32(input)? as usize;
    let digest = take::<32>(input)?;
    if index >= MAX_CHUNKS || bytes.is_empty() || hash(&[bytes]) != digest {
        return Err(ReplayError::DeploymentWitness);
    }
    Ok(Effects::status(Status::Success, ZERO, ZERO))
}

fn finalize(
    cx: &LifecycleContext<'_>,
    pre_code: Path,
    compiler: &mut Compiler,
) -> Result<Effects, ReplayError> {
    let Prepared {
        metadata,
        instrumented,
    } = prepare(cx, &pre_code, compiler)?;
    let Some((instrumented, (policy, owner))) = instrumented.zip(decode_metadata(metadata)) else {
        return Ok(Effects::status(Status::ValidationFailed, ZERO, ZERO));
    };
    let code = hash(&[&instrumented]);
    let contract = hash(&[&cx.caller, &cx.index.to_be_bytes(), &cx.chain_id]);
    let mut effects = Effects::status(Status::Success, contract, code);
    write_code(&mut effects, pre_code);
    effects.write(&POLICY, Some(vec![policy]));
    if policy == 1 {
        effects.write(&OWNER, Some(caller_hash(&owner).to_vec()));
    }
    effects.return_data.extend_from_slice(&pre_code);
    effects.return_data.extend_from_slice(&code);
    Ok(effects)
}

struct ContractState<'a, 'b> {
    target: Path,
    state: StateView<'a>,
    reads: &'b mut BTreeSet<Path>,
}

impl<'a> ContractState<'a, '_> {
    fn get(&mut self, key: &[u8]) -> Result<Option<&'a [u8]>, ReplayError> {
        let path = hash(&[&self.target, key]);
        self.reads.insert(path);
        self.state.get(&path)
    }

    fn owner_authorized(&mut self, caller: &[u8; 20]) -> Result<bool, ReplayError> {
        let policy = self.get(&POLICY)?;
        let owner = self.get(&OWNER)?;
        Ok(policy == Some(&[1]) && owner.is_some_and(|owner| owner == caller_hash(caller)))
    }
}

fn read_code_hash(code: Option<&[u8]>) -> Result<Option<Path>, ReplayError> {
    code.map(|value| value.try_into().map_err(|_| ReplayError::State))
        .transpose()
}

fn upgrade(
    cx: &LifecycleContext<'_>,
    state: &mut ContractState<'_, '_>,
    code: Option<&[u8]>,
    new_pre_code: Path,
    compiler: &mut Compiler,
) -> Result<Effects, ReplayError> {
    state.get(&PRE_CODE)?;
    let authorized = state.owner_authorized(&cx.caller)?;
    let current = read_code_hash(code)?;
    let contract = state.target;
    if current.is_none() || !authorized {
        if !cx.staging.is_empty() {
            return Err(ReplayError::DeploymentWitness);
        }
        return Ok(match current {
            None => Effects::status(Status::ValidationFailed, contract, ZERO),
            Some(current) => Effects::status(Status::Unauthorized, contract, current),
        });
    }
    let current = current.expect("authorized contract code");
    let Prepared { instrumented, .. } = prepare(cx, &new_pre_code, compiler)?;
    let new_code = instrumented.map(|bytes| hash(&[&bytes]));
    let Some(new_code) = new_code.filter(|code| *code != current) else {
        return Ok(Effects::status(Status::ValidationFailed, contract, current));
    };
    let mut effects = Effects::status(Status::Success, contract, new_code);
    write_code(&mut effects, new_pre_code);
    effects.return_data.extend_from_slice(&current);
    effects.return_data.extend_from_slice(&new_code);
    Ok(effects)
}

fn transfer(
    cx: &LifecycleContext<'_>,
    state: &mut ContractState<'_, '_>,
    code: Option<&[u8]>,
    owner: [u8; 20],
) -> Result<Effects, ReplayError> {
    let authorized = state.owner_authorized(&cx.caller)?;
    let Some(code) = read_code_hash(code)? else {
        return Ok(Effects::status(
            Status::ValidationFailed,
            state.target,
            ZERO,
        ));
    };
    if !authorized {
        return Ok(Effects::status(Status::Unauthorized, state.target, code));
    }
    let mut effects = Effects::status(Status::Success, state.target, code);
    if owner == [0; 20] {
        effects.write(&POLICY, Some(vec![0]));
        effects.write(&OWNER, None);
    } else {
        effects.write(&OWNER, Some(caller_hash(&owner).to_vec()));
    }
    Ok(effects)
}

fn buy_storage(
    state: &mut ContractState<'_, '_>,
    code: Option<&[u8]>,
    added: u64,
) -> Result<Effects, ReplayError> {
    let leaf = state.get(&QUOTA)?;
    let current = read_code_hash(code)?;
    let (purchased, used) = decode_quota(leaf)?;
    let Some(code) = current else {
        return Ok(Effects::status(
            Status::ValidationFailed,
            state.target,
            ZERO,
        ));
    };
    let Some(updated) = purchased.checked_add(added) else {
        return Ok(Effects::status(
            Status::ValidationFailed,
            state.target,
            code,
        ));
    };
    let mut effects = Effects::status(Status::Success, state.target, code);
    effects.write(&QUOTA, Some(quota_value(updated, used)));
    Ok(effects)
}

fn write_code(effects: &mut Effects, pre_code: Path) {
    effects.write(&CODE, Some(effects.code.to_vec()));
    effects.write(&PRE_CODE, Some(pre_code.to_vec()));
}

fn caller_hash(caller: &[u8; 20]) -> Path {
    hash(&[b"L1_CALLER:", caller])
}

fn decode_metadata(mut metadata: &[u8]) -> Option<(u8, [u8; 20])> {
    let version: [u8; 2] = take(&mut metadata).ok()?;
    let [policy] = take(&mut metadata).ok()?;
    let owner = take(&mut metadata).ok()?;
    if version != [0, 1]
        || !metadata.is_empty()
        || policy > 1
        || (policy == 0) != (owner == [0; 20])
    {
        return None;
    }
    Some((policy, owner))
}

struct Prepared<'a> {
    metadata: &'a [u8],
    instrumented: Option<Vec<u8>>,
}

fn prepare<'a>(
    cx: &LifecycleContext<'a>,
    pre_code: &Path,
    compiler: &mut Compiler,
) -> Result<Prepared<'a>, ReplayError> {
    let (metadata, source) = match cx.consumed_deployment {
        Some(commitment) => verify_consumed_staging(cx, pre_code, &commitment),
        None => verify_anchored_staging(cx, pre_code),
    }
    .map_err(|_| ReplayError::DeploymentWitness)?;
    let instrumented = if &hash(&[source]) == pre_code {
        compiler.instrument(source)?
    } else {
        None
    };
    Ok(Prepared {
        metadata,
        instrumented,
    })
}

fn verify_consumed_staging<'a>(
    cx: &LifecycleContext<'a>,
    pre_code: &Path,
    commitment: &Path,
) -> Result<(&'a [u8], &'a [u8]), ReplayError> {
    let mut witness = cx.staging;
    let start = read_u64(&mut witness)?;
    let metadata = sized(&mut witness, MAX_METADATA)?;
    let source = sized(&mut witness, MAX_SOURCE)?;
    finish(witness)?;
    if source.is_empty() {
        return Err(ReplayError::DeploymentWitness);
    }
    let chunks = source.chunks(CHUNK_BYTES);
    let mut preimage = b"zeno:consumed-deployment:v1\0".to_vec();
    preimage.extend_from_slice(&cx.domain.to_be_bytes());
    preimage.extend_from_slice(&cx.caller);
    preimage.extend_from_slice(pre_code);
    preimage.extend_from_slice(&start.to_be_bytes());
    preimage.extend_from_slice(&hash(&[metadata]));
    preimage.extend_from_slice(&(source.len() as u64).to_be_bytes());
    preimage.extend_from_slice(&(chunks.len() as u32).to_be_bytes());
    for chunk in chunks {
        preimage.extend_from_slice(&hash(&[chunk]));
    }
    if &hash(&[&preimage]) != commitment {
        return Err(ReplayError::DeploymentWitness);
    }
    Ok((metadata, source))
}

fn verify_anchored_staging<'a>(
    cx: &LifecycleContext<'a>,
    pre_code: &Path,
) -> Result<(&'a [u8], &'a [u8]), ReplayError> {
    let mut witness = cx.staging;
    let (values, proof) = SparseWitness::read(&mut witness, MAX_CHUNKS + 1)?;
    if proof.pre_root != cx.anchor.state_root {
        return Err(ReplayError::DeploymentWitness);
    }
    let domain = cx.domain.to_be_bytes();
    let key = settlement_path(&[&[0x0a], &domain, &cx.caller, pre_code]);
    let mut record = values
        .get(&key)
        .map(Vec::as_slice)
        .ok_or(ReplayError::DeploymentWitness)?;
    let metadata_hash = take::<32>(&mut record)?;
    let size = abi_u64(&mut record, 8)?;
    let count = abi_u64(&mut record, 4)? as usize;
    let start = abi_u64(&mut record, 8)?;
    let received = abi_u64(&mut record, 4)? as usize;
    finish(record)?;
    if !valid_shape(size, count)
        || received != count
        || proof.paths.len() != count + 1
        || !cx
            .anchor
            .height
            .checked_sub(start)
            .is_some_and(|age| age < EXPIRY)
    {
        return Err(ReplayError::DeploymentWitness);
    }
    let metadata = sized(&mut witness, MAX_METADATA)?;
    let source = sized(&mut witness, MAX_SOURCE)?;
    finish(witness)?;
    if hash(&[metadata]) != metadata_hash || source.len() != size as usize {
        return Err(ReplayError::DeploymentWitness);
    }
    for (index, chunk) in source.chunks(CHUNK_BYTES).enumerate() {
        let key = settlement_path(&[
            &[0x1c],
            &domain,
            &cx.caller,
            pre_code,
            &start.to_be_bytes(),
            &(index as u32).to_be_bytes(),
        ]);
        if values.get(&key).map(Vec::as_slice) != Some(&hash(&[chunk])) {
            return Err(ReplayError::DeploymentWitness);
        }
    }
    Ok((metadata, source))
}

fn abi_u64(input: &mut &[u8], width: usize) -> Result<u64, ReplayError> {
    let word: Path = take(input)?;
    if word[..32 - width].iter().any(|byte| *byte != 0) {
        return Err(ReplayError::DeploymentWitness);
    }
    Ok(u64::from_be_bytes(
        word[24..].try_into().expect("ABI word tail"),
    ))
}

fn valid_shape(size: u64, count: usize) -> bool {
    size != 0
        && size <= MAX_SOURCE as u64
        && count <= MAX_CHUNKS
        && count == (size as usize).div_ceil(CHUNK_BYTES)
}
