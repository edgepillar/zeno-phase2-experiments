use serde_cbor::Value;

fn field<'a>(object: &'a Value, name: &str) -> &'a Value {
    let Value::Map(fields) = object else {
        panic!("Expected a CBOR object");
    };
    fields.get(&Value::Text(name.to_owned())).expect("Expected fixture field")
}

fn fixed_bytes(value: &Value, length: usize) -> Vec<u8> {
    let decoded = match value {
        Value::Bytes(bytes) => bytes.clone(),
        Value::Array(bytes) => bytes.iter().map(|entry| u8::try_from(integer(entry)).unwrap()).collect(),
        Value::Text(text) => {
            let hex = text.strip_prefix("0x").unwrap_or(text);
            assert_eq!(hex.len(), 2 * length);
            (0..hex.len()).step_by(2).map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap()).collect()
        }
        _ => panic!("Expected fixed-width CBOR bytes"),
    };
    assert_eq!(decoded.len(), length);
    decoded
}

fn integer(value: &Value) -> u64 {
    let Value::Integer(number) = value else {
        panic!("Expected a CBOR integer");
    };
    u64::try_from(*number).expect("Expected a uint64")
}

pub fn source_profile(witness: &[u8]) -> Vec<u8> {
    let input: Value = serde_cbor::from_slice(witness).expect("Read the pinned fixture");
    let forks = field(&input, "forks");
    let mut bytes = fixed_bytes(field(&input, "genesis_root"), 32);
    for name in ["genesis", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas"] {
        let fork = field(forks, name);
        bytes.extend_from_slice(&integer(field(fork, "epoch")).to_be_bytes());
        bytes.extend_from_slice(&fixed_bytes(field(fork, "fork_version"), 4));
    }
    bytes.extend_from_slice(&integer(field(&input, "expected_current_slot")).to_be_bytes());
    bytes
}
