use super::*;
use crate::prefix::{AdmissionAnchor, AdmissionRecord, InputPrefix, PrefixError, replay_inputs};

fn asset_flows() -> [AssetFlow; 2] {
    let mut first = AssetFlow {
        asset: [0; 32],
        deposit_credit: [0; 32],
        withdrawal_debit: [0; 32],
    };
    first.asset[31] = 0x11;
    first.deposit_credit[16] = 1;
    first.deposit_credit[31] = 0x42;
    first.withdrawal_debit[31] = 0x13;

    let mut second = AssetFlow {
        asset: [0; 32],
        deposit_credit: [0; 32],
        withdrawal_debit: [0; 32],
    };
    second.asset[31] = 0x22;
    second.withdrawal_debit[31] = 55;
    [first, second]
}

fn claim(flows: &[AssetFlow]) -> Claim<'_> {
    let mut submitter = [0x20; 20];
    submitter[0] = 0;
    let mut fees = [0; 32];
    fees[15] = 1;
    fees[31] = 5;
    Claim {
        chain_id: 0x0102_0304_0506_0708,
        genesis_hash: [0x10; 32],
        domain_id: 0x1020_3040,
        protocol_version: 3,
        outbox_version: 1,
        da_mode_version: 1,
        batch_id: 0x1112_1314_1516_1718,
        submitter,
        program_key: [0x08; 32],
        verifier_profile: [0x30; 32],
        verifier_epoch: 2,
        start_ordinal: 19,
        end_ordinal: 21,
        first_global_index: 100,
        last_global_index: 103,
        start_prefix_hash: [0x40; 32],
        end_prefix_hash: [0x41; 32],
        pre_state_root: [0x42; 32],
        post_state_root: [0x43; 32],
        input_root: [0x44; 32],
        receipt_root: [0x45; 32],
        event_root: [0x46; 32],
        outbox_root: [0x47; 32],
        da_hash: [0x48; 32],
        da_mode: 1,
        total_batch_fees: fees,
        total_batch_gas: 75_000_000,
        asset_flows: flows,
    }
}

#[test]
fn shared_claim_vector() {
    let flows = asset_flows();
    let expected = include_str!("testdata/two-assets.hex").trim();
    let want: Vec<u8> = (0..expected.len()).step_by(2)
        .map(|offset| u8::from_str_radix(&expected[offset..offset + 2], 16).unwrap())
        .collect();
    let got = claim(&flows).encode().unwrap();
    assert_eq!(got.len(), 732);
    assert_eq!(got, want);
}

#[test]
fn range_and_asset_bounds() {
    let mut first = claim(&[]);
    first.start_ordinal = 0;
    first.end_ordinal = 1;
    first.first_global_index = 0;
    first.last_global_index = 0;
    assert_eq!(first.encode().unwrap().len(), FIXED_SIZE);
    first.last_global_index = 1;
    assert_eq!(first.encode(), Err(EncodeError::GlobalInputRange));

    let mut flows = asset_flows();
    flows[1].asset = flows[0].asset;
    assert_eq!(claim(&flows).encode(), Err(EncodeError::AssetOrder));

    let mut cap = [flows[0]; MAX_ASSETS];
    for (index, flow) in cap.iter_mut().enumerate() {
        flow.asset[31] = (index + 1) as u8;
    }
    assert_eq!(claim(&cap).encode().unwrap().len(), 2_076);
    let too_many = [flows[0]; MAX_ASSETS + 1];
    assert_eq!(claim(&too_many).encode(), Err(EncodeError::AssetCount));
}

fn decode_words(text: &str) -> Vec<Vec<u8>> {
    text.split_whitespace()
        .map(|hex| (0..hex.len()).step_by(2)
            .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
            .collect())
        .collect()
}

fn prefix_vector(expected: &[Vec<u8>]) -> (Vec<AdmissionRecord<'_>>, Vec<InputPrefix>) {
    assert_eq!(expected.len(), 17);
    let initial = claim(&[]);
    let start = InputPrefix::new(initial.chain_id, initial.genesis_hash, initial.domain_id);
    assert_eq!(&start.endpoint.hash[..], expected[0].as_slice());
    let mut records = Vec::new();
    let mut prefixes = Vec::new();
    prefixes.push(start);
    for index in 0..8 {
        let bytes = &expected[2 * index + 1];
        let mut sender = [0x20 + index as u8; 20];
        sender[0] = 0;
        let mut fee = [0; 32];
        match index {
            4 => { fee[30] = 3; fee[31] = 232; }
            7 => { fee[15] = 1; fee[31] = 0x43; }
            _ => (),
        }
        let record = AdmissionRecord {
            domain_id: start.domain_id,
            ordinal: index as u64,
            global_index: (11 + 3 * index) as u64,
            sender,
            anchor: AdmissionAnchor {
                version: 3,
                height: (1000 + index) as u64,
                unix_time: (1_700_000_000 + 10 * index) as u64,
                hash: [0x60 + index as u8; 32],
                state_root: [0x70 + index as u8; 32],
            },
            developer_fee: fee,
            input: &bytes[164..],
            consumed_deployment: None,
        };
        assert_eq!(record.encode().unwrap().as_slice(), bytes.as_slice());
        let next = prefixes[index].append(&record).unwrap();
        assert_eq!(&next.endpoint.hash[..], expected[2 * index + 2].as_slice());
        records.push(record);
        prefixes.push(next);
    }
    (records, prefixes)
}

#[test]
fn admission_prefix_shared_vector() {
    let expected = decode_words(include_str!("testdata/admission-prefix-v1.hex"));
    let (records, prefixes) = prefix_vector(&expected);
    for (count, root) in [
        (5, "074288b9fa53e780096e8e40fa3c8e6b90a3320e9451e6b74e6fc4f37a88ad36"),
        (8, "47f19e1e068fa6f6ba7f62688536a8956f4d8d865a4e161e5e024e0f5ec3ad09"),
    ] {
        let summary = replay_inputs(prefixes[0], prefixes[count].endpoint, &records[..count]).unwrap();
        assert_eq!(&summary.input_root[..], decode_words(root)[0].as_slice());
    }
    let remaining = replay_inputs(prefixes[2], prefixes[8].endpoint, &records[2..]).unwrap();
    let mut fees = [0; 32];
    fees[15] = 1;
    fees[30] = 4;
    fees[31] = 0x2b;
    assert_eq!(remaining.total_fees, fees);
    assert_eq!(remaining.authorized_gas, 0);
    assert_eq!((remaining.first_global_index, remaining.end.last_global_index), (17, 32));
}

#[test]
fn replay_claim_from_retained_endpoint() {
    let expected = decode_words(include_str!("testdata/admission-prefix-v1.hex"));
    let (records, prefixes) = prefix_vector(&expected);
    let summary = replay_inputs(prefixes[0], prefixes[2].endpoint, &records[..2]).unwrap();
    assert_eq!(summary.authorized_gas, 300);
    let mut flows = summary.deposits.clone();
    assert_eq!(flows.len(), 2);
    assert_eq!((flows[0].deposit_credit[31], flows[1].deposit_credit[31]), (2, 1));
    flows[1].withdrawal_debit[31] = 1;
    let mut public = claim(&flows);
    public.start_ordinal = 0;
    public.end_ordinal = 2;
    public.start_prefix_hash = summary.start.endpoint.hash;
    public.end_prefix_hash = summary.end.endpoint.hash;
    public.first_global_index = summary.first_global_index;
    public.last_global_index = summary.end.last_global_index;
    public.input_root = summary.input_root;
    public.total_batch_fees = summary.total_fees;
    public.total_batch_gas = summary.authorized_gas + 25;
    assert_eq!(summary.check_claim_inputs(&public), Ok(()));
    let wanted = decode_words(include_str!("testdata/admission-claim-v1.hex"));
    assert_eq!(public.encode().unwrap(), wanted[0]);

    assert_eq!(
        replay_inputs(prefixes[2], prefixes[2].endpoint, &records[..2]).err(),
        Some(PrefixError::Interval),
    );
    let mut alternate = records[1];
    alternate.anchor.height += 1;
    alternate.anchor.hash[0] ^= 1;
    alternate.anchor.state_root[0] ^= 1;
    let reorganized = prefixes[1].append(&alternate).unwrap();
    assert_eq!(
        replay_inputs(prefixes[0], reorganized.endpoint, &records[..2]).err(),
        Some(PrefixError::Endpoint),
    );
    let mut changed = flows.clone();
    changed[1].deposit_credit[31] += 1;
    public.asset_flows = &changed;
    assert_eq!(summary.check_claim_inputs(&public), Err(PrefixError::ClaimDeposits));
}
