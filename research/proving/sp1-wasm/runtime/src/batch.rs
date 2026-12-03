use alloc::{collections::BTreeMap, vec::Vec};
use zeno_settlement_claim::{
    AssetFlow, Claim,
    prefix::add_u256,
    replay_witness::{WitnessError, replay_admissions},
};

use crate::{
    Path, ReplayError,
    admitted::AdmittedTransition,
    caps::{Caps, MAX_ASSETS},
    commitments::{ZERO, hash, merkle_leaf, merkle_root_from_leaves},
    compiler::Compiler,
    da,
    effects::decode_result,
    transition::{AppliedTransition, apply_batch},
    wire::{MAX_WITNESS, finish, read_u64, sized, take},
};

pub const BATCH_WITNESS: &[u8] = b"zeno:admitted-batch-witness:v1\0";
pub const BATCH_WITNESS_V2: &[u8] = b"zeno:admitted-batch-witness:v2\0";

/// Derive the draft Settlement claim for an admitted Wasm range.
/// The guest program fixes the runtime network name for this witness domain.
pub fn replay_batch(witness: &[u8], network_name: &[u8]) -> Result<Vec<u8>, ReplayError> {
    if witness.len() > MAX_WITNESS || network_name.is_empty() {
        return Err(ReplayError::Witness);
    }
    let (protocol_version, mut fields) =
        if let Some(fields) = witness.strip_prefix(BATCH_WITNESS_V2) {
            (2, fields)
        } else {
            (
                1,
                witness
                    .strip_prefix(BATCH_WITNESS)
                    .ok_or(ReplayError::Witness)?,
            )
        };
    let batch_id = read_u64(&mut fields)?;
    let pre = take(&mut fields)?;
    let submitter = take(&mut fields)?;
    let program_key = take(&mut fields)?;
    let verifier_profile = take(&mut fields)?;
    let verifier_epoch = read_u64(&mut fields)?;
    let (summary, records) =
        replay_admissions(sized(&mut fields, MAX_WITNESS)?).map_err(ReplayError::Admission)?;
    let bundle = sized(&mut fields, MAX_WITNESS)?;
    let mut da_fields = bundle;
    let chain_id = hash(&[b"ZENON_WASM_L2:", network_name]);
    let mut post = pre;
    let mut outputs = BatchOutputs::default();
    let mut compiler = Compiler::default();
    for record in records {
        let requires_deployment = protocol_version == 2 && matches!(record.input[0], 4 | 5);
        if record.consumed_deployment.is_some() != requires_deployment {
            return Err(ReplayError::DeploymentWitness);
        }
        let AdmittedTransition {
            transition,
            state,
            proof,
            mut caps,
        } = AdmittedTransition::read(&mut fields, batch_id, chain_id, post, record)?;
        let native = da::read_record(
            &mut da_fields,
            record.global_index,
            record.input,
            &state,
            &proof,
        )
        .map_err(|_| ReplayError::DaWitness)?;
        let applied = apply_batch(
            transition,
            state,
            &proof,
            &mut caps,
            record,
            native.chunk,
            &mut compiler,
        )?;
        if applied.result != native.result {
            return Err(ReplayError::DaWitness);
        }
        outputs.add(&applied, &mut caps)?;
        post = applied.post;
    }
    finish(fields)?;
    finish(da_fields).map_err(|_| ReplayError::DaWitness)?;
    let BatchOutputs {
        receipts,
        events,
        outbox,
        totals,
    } = outputs;
    let flows = totals.into_flows();
    let claim = Claim {
        chain_id: summary.start.chain_id,
        genesis_hash: summary.start.genesis_hash,
        domain_id: summary.start.domain_id,
        protocol_version,
        outbox_version: 1,
        da_mode_version: 1,
        batch_id,
        submitter,
        program_key,
        verifier_profile,
        verifier_epoch,
        start_ordinal: summary.start.endpoint.ordinal,
        end_ordinal: summary.end.endpoint.ordinal,
        first_global_index: summary.first_global_index,
        last_global_index: summary.end.last_global_index,
        start_prefix_hash: summary.start.endpoint.hash,
        end_prefix_hash: summary.end.endpoint.hash,
        pre_state_root: pre,
        post_state_root: post,
        input_root: summary.input_root,
        receipt_root: merkle_root_from_leaves(receipts),
        event_root: merkle_root_from_leaves(events),
        outbox_root: merkle_root_from_leaves(outbox),
        da_hash: hash(&[bundle]),
        da_mode: 0,
        total_batch_fees: summary.total_fees,
        total_batch_gas: summary.authorized_gas,
        asset_flows: &flows,
    };
    summary
        .check_claim_inputs(&claim)
        .map_err(|error| ReplayError::Admission(WitnessError::Prefix(error)))?;
    claim
        .encode()
        .map_err(|error| ReplayError::Admission(WitnessError::Claim(error)))
}

#[derive(Default)]
struct BatchOutputs {
    receipts: Vec<Path>,
    events: Vec<Path>,
    outbox: Vec<Path>,
    totals: Totals,
}

impl BatchOutputs {
    fn add(&mut self, applied: &AppliedTransition, caps: &mut Caps<'_>) -> Result<(), ReplayError> {
        let result = decode_result(&applied.result)?;
        let (asset, deposit) = applied.deposit;
        if deposit != ZERO {
            self.totals.add_deposit(asset, &deposit)?;
        }
        for message in &result.messages {
            if let Some((asset, amount)) = message.withdrawal {
                let cap = if message.source == ZERO {
                    None
                } else {
                    Some(caps.get(&asset)?)
                };
                self.totals.add_withdrawal(asset, &amount, cap)?;
            }
        }
        self.totals.check_prefix()?;
        self.receipts.push(merkle_leaf(&applied.receipt));
        self.events
            .extend(result.events.iter().map(|event| merkle_leaf(event.encoded)));
        self.outbox.extend(
            result
                .messages
                .iter()
                .map(|message| merkle_leaf(message.encoded)),
        );
        Ok(())
    }
}

#[derive(Default)]
struct AssetTotals {
    deposit_credit: Path,
    withdrawal_debit: Path,
    cap_total: Path,
    cap_limit: Path,
}

#[derive(Default)]
struct Totals(BTreeMap<Path, AssetTotals>);

impl Totals {
    fn add_deposit(&mut self, asset: Path, amount: &Path) -> Result<(), ReplayError> {
        let entry = self.0.entry(asset).or_default();
        entry.deposit_credit =
            add_u256(&entry.deposit_credit, amount).ok_or(ReplayError::BatchAmountOverflow)?;
        Ok(())
    }

    fn add_withdrawal(
        &mut self,
        asset: Path,
        amount: &Path,
        cap: Option<Path>,
    ) -> Result<(), ReplayError> {
        let entry = self.0.entry(asset).or_default();
        entry.withdrawal_debit =
            add_u256(&entry.withdrawal_debit, amount).ok_or(ReplayError::BatchAmountOverflow)?;
        if let Some(cap) = cap {
            entry.cap_total =
                add_u256(&entry.cap_total, amount).ok_or(ReplayError::BatchAmountOverflow)?;
            entry.cap_limit = entry.cap_limit.max(cap);
        }
        Ok(())
    }

    fn check_prefix(&self) -> Result<(), ReplayError> {
        if self.0.len() > MAX_ASSETS {
            return Err(ReplayError::BatchAssetLimit);
        }
        if self
            .0
            .values()
            .any(|entry| entry.cap_total > entry.cap_limit)
        {
            return Err(ReplayError::BatchWithdrawalCap);
        }
        Ok(())
    }

    fn into_flows(self) -> Vec<AssetFlow> {
        self.0
            .into_iter()
            .filter_map(|(asset, totals)| {
                (totals.deposit_credit != ZERO || totals.withdrawal_debit != ZERO).then_some(
                    AssetFlow {
                        asset,
                        deposit_credit: totals.deposit_credit,
                        withdrawal_debit: totals.withdrawal_debit,
                    },
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::{env, fs, path::PathBuf};
    use super::*;

    #[test]
    #[ignore = "requires native Go Driver batch fixtures"]
    fn batch_claims_match_go_and_reject_wrong_data() {
        let dir =
            PathBuf::from(env::var_os("ZENO_SP1_REPLAY_FIXTURES").expect("fixture directory"));
        let load =
            |name, extension| fs::read(dir.join(self::std::format!("{name}.{extension}"))).unwrap();
        let network = b"admission-fixture";
        for name in ["batch-main", "batch-resume"] {
            let witness = load(name, "witness");
            assert_eq!(
                replay_batch(&witness, network).unwrap(),
                load(name, "public"),
                "{name}"
            );
        }
        for name in ["batch-da-result", "batch-da-proof"] {
            assert!(
                matches!(
                    replay_batch(&load(name, "witness"), network),
                    Err(ReplayError::DaWitness)
                ),
                "{name}"
            );
        }
        assert!(matches!(
            replay_batch(&load("batch-cap-cut", "witness"), network),
            Err(ReplayError::BatchWithdrawalCap)
        ));
        assert!(matches!(
            replay_batch(&load("batch-main", "witness"), b"different-network"),
            Err(ReplayError::DaWitness)
        ));
    }

    #[test]
    #[ignore = "requires native Go Driver lifecycle fixtures and the deployment compiler"]
    fn lifecycle_claims_match_go_and_reject_wrong_staging() {
        let dir =
            PathBuf::from(env::var_os("ZENO_SP1_REPLAY_FIXTURES").expect("fixture directory"));
        let load = |name: &str, extension: &str| {
            fs::read(dir.join(self::std::format!("{name}.{extension}"))).unwrap()
        };
        let network = b"admission-fixture";
        for prefix in ["lifecycle", "consumed-deployment"] {
            for range in ["full", "staging", "resume"] {
                let name = self::std::format!("{prefix}-{range}");
                assert_eq!(
                    replay_batch(&load(name.as_str(), "witness"), network).unwrap(),
                    load(name.as_str(), "public"),
                    "{name}"
                );
            }
            for control in ["wrong-stage", "wrong-chunk"] {
                let name = self::std::format!("{prefix}-{control}");
                assert!(
                    matches!(
                        replay_batch(&load(name.as_str(), "witness"), network),
                        Err(ReplayError::DeploymentWitness)
                    ),
                    "{name}"
                );
            }
        }
        for (name, tag) in [
            ("lifecycle-resume", BATCH_WITNESS_V2),
            ("consumed-deployment-resume", BATCH_WITNESS),
        ] {
            let mut witness = load(name, "witness");
            witness[..tag.len()].copy_from_slice(tag);
            assert!(matches!(
                replay_batch(&witness, network),
                Err(ReplayError::DeploymentWitness)
            ));
        }
    }

    #[test]
    fn checks_the_amount_and_asset_bounds() {
        let mut totals = Totals::default();
        let mut one = ZERO;
        one[31] = 1;
        totals.add_withdrawal(one, &[u8::MAX; 32], None).unwrap();
        assert!(matches!(
            totals.add_withdrawal(one, &one, None),
            Err(ReplayError::BatchAmountOverflow)
        ));

        let mut totals = Totals::default();
        for index in 0..MAX_ASSETS {
            let mut asset = ZERO;
            asset[31] = index as u8;
            totals.add_withdrawal(asset, &ZERO, Some(ZERO)).unwrap();
        }
        assert!(totals.check_prefix().is_ok());
        let mut extra = ZERO;
        extra[31] = MAX_ASSETS as u8;
        totals.add_withdrawal(extra, &ZERO, Some(ZERO)).unwrap();
        assert!(matches!(
            totals.check_prefix(),
            Err(ReplayError::BatchAssetLimit)
        ));
        assert!(totals.into_flows().is_empty());
    }
}
