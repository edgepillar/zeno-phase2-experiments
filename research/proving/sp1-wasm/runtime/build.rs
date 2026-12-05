use std::{env, fs, path::PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

fn main() {
    const TABLE_ENV: &str = "ZENO_EXECUTOR_GAS_TABLE";
    const TABLE_SHA256: &str = "1a1cab016d17033fddea289e0e56ba8d382a61f6bf8d65f6b939012b905cbe02";
    println!("cargo:rerun-if-env-changed={TABLE_ENV}");
    let table_path = env::var_os(TABLE_ENV)
        .map(PathBuf::from)
        .expect("pinned executor gas table");
    println!("cargo:rerun-if-changed={}", table_path.display());
    let table_bytes = fs::read(table_path).expect("read executor gas table");
    assert_eq!(format!("{:x}", Sha256::digest(&table_bytes)), TABLE_SHA256);
    let table: Value = serde_json::from_slice(&table_bytes).expect("parse gas table");
    assert_eq!(table["metering_version"].as_u64(), Some(1));

    let load = &table["per_input_charges"];
    let instance = &load["instantiate"];
    let effects = &table["post_execution_effect_charges"];
    let charges = [
        (
            "INITIAL_PAGE",
            &table["memory_model"]["memory_grow_per_page"],
        ),
        (
            "STORAGE_LEN",
            &table["host_functions"]["storage_len"]["base"],
        ),
        (
            "STORAGE_READ",
            &table["host_functions"]["storage_read"]["base"],
        ),
        (
            "STORAGE_READ_WORD",
            &table["host_functions"]["storage_read"]["per_32_bytes"],
        ),
        ("ABORT", &table["host_functions"]["abort"]["base"]),
        (
            "ABORT_WORD",
            &table["host_functions"]["abort"]["per_32_bytes"],
        ),
        ("WITNESS_KEY", &table["witness_key"]["cost"]),
        ("LOAD_CALL", &load["min_call"]),
        ("LOAD_GLOBAL", &instance["per_global"]),
        ("LOAD_FUNCTION", &instance["per_function"]),
        ("LOAD_SEGMENT", &instance["per_data_segment"]),
        ("LOAD_ELEMENT", &instance["per_element_entry"]),
        ("LOAD_TABLE", &instance["per_table_entry"]),
        ("LOAD_CODE_WORD", &load["code"]["per_32_bytes"]),
        ("LOAD_WITNESSES", &load["runtime_witness_keys"]),
        ("RESULT_WORD", &table["result_blob"]["per_32_bytes"]),
        ("DIFF", &effects["state_diff_entry"]["base"]),
        ("DIFF_WORD", &effects["state_diff_entry"]["per_32_bytes"]),
        ("EVENT", &effects["event"]["base"]),
        ("EVENT_WORD", &effects["event"]["per_32_bytes"]),
        ("OUTBOX", &effects["outbox_message"]["base"]),
        ("OUTBOX_WORD", &effects["outbox_message"]["per_32_bytes"]),
        ("RETURN", &effects["return_data"]["base"]),
        ("RETURN_WORD", &effects["return_data"]["per_32_bytes"]),
    ];
    let mut constants = String::new();
    for (name, raw) in charges {
        let cost = raw.as_u64().expect("gas table charge");
        constants.push_str(&format!("pub(crate) const {name}: u64 = {cost};\n"));
    }
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("cargo output directory"));
    fs::write(output.join("gas.rs"), constants).expect("write verified gas constants");

    if env::var_os("CARGO_FEATURE_NATIVE_INSTRUMENTOR").is_some() {
        write_instrumentation_costs(&table, &output);
    } else {
        embed_deployment_compiler(&output);
    }
}

fn write_instrumentation_costs(table: &Value, output: &std::path::Path) {
    let mut opcode_costs = [0u64; 256];
    let opcodes = table["opcodes"].as_array().expect("opcode gas table");
    assert_eq!(opcodes.len(), 104);
    for opcode in opcodes {
        let index = opcode["opcode"].as_str().expect("opcode hex");
        let index = usize::from_str_radix(&index[2..], 16).expect("opcode byte");
        let cost = opcode["cost"].as_u64().expect("opcode cost");
        assert_eq!(opcode_costs[index], 0);
        assert!(cost > 0);
        opcode_costs[index] = cost;
    }
    let local = table["function_entry"]["gas_per_local"].as_u64().expect("locals charge");
    let target = table["surcharges"]["br_table"]["per_target_entry"].as_u64().expect("br_table charge");
    fs::write(
        output.join("instrument_gas.rs"),
        format!(
            "const OPCODE_COST: [u64; 256] = {opcode_costs:?};\n\
             const LOCAL_COST: u64 = {local};\n\
             const BR_TARGET_COST: u64 = {target};\n"
        ),
    )
    .expect("write verified opcode costs");
}

fn embed_deployment_compiler(output: &std::path::Path) {
    const COMPILER_ENV: &str = "ZENO_DEPLOY_COMPILER_WASM";
    const COMPILER_SHA256: &str =
        "72eb8cf885a7bb95882e0c0e0f39877587268aabad37a7e41893285b20c3aa2c";
    println!("cargo:rerun-if-env-changed={COMPILER_ENV}");
    let compiler = env::var_os(COMPILER_ENV).map_or_else(Vec::new, |path| {
        let path = PathBuf::from(path);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = fs::read(path).expect("read deployment compiler WASM");
        assert_eq!(format!("{:x}", Sha256::digest(&bytes)), COMPILER_SHA256);
        bytes
    });
    fs::write(output.join("deploy-compiler.wasm"), compiler).expect("embed deployment compiler");
}
