extern crate std;

use sha3::{Digest, Sha3_256};
use std::{env, fs, path::PathBuf, println};
use wasm_encoder::{
    CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction, MemorySection,
    MemoryType, Module, TypeSection, ValType,
};

use super::instrument;

#[test]
fn writes_deterministic_core_wasm() {
    let mut types = TypeSection::new();
    types.ty().function([ValType::I32, ValType::I32], [ValType::I64]);
    let mut functions = FunctionSection::new();
    functions.function(0);
    let mut memories = MemorySection::new();
    memories.memory(MemoryType {
        minimum: 1,
        maximum: None,
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0).export("run", ExportKind::Func, 0);
    let mut body = Function::new([]);
    body.instruction(&Instruction::I64Const(0)).instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&body);
    let source = Module::new()
        .section(&types)
        .section(&functions)
        .section(&memories)
        .section(&exports)
        .section(&code)
        .as_slice()
        .to_vec();
    let generated = instrument(&source).expect("instrument valid fixture");
    assert_eq!(generated, instrument(&source).expect("repeat instrumentation"));
    assert_ne!(generated, source);
}

#[test]
#[ignore = "requires fixtures generated from the pinned Go compiler and SDK"]
fn matches_go_instrumentation_bytes() {
    let root = PathBuf::from(env::var_os("ZENO_INSTRUMENT_PARITY").expect("parity fixtures"));
    let manifest = fs::read_to_string(root.join("manifest.tsv")).expect("parity manifest");
    let mut count = 0;
    let mut rejected = 0;
    for line in manifest.lines() {
        let (name, expectation) = line.split_once('\t').expect("fixture name and Go outcome");
        let source = fs::read(root.join(std::format!("{name}.wasm"))).expect("original Wasm");
        if expectation == "rejected" {
            assert!(instrument(&source).is_err(), "{name}: Go rejected the fixture");
            rejected += 1;
            println!("{name}\trejected");
            continue;
        }
        let expected = fs::read(root.join(std::format!("{name}.go.wasm"))).expect("Go Wasm");
        let generated = instrument(&source).unwrap_or_else(|error| panic!("{name}: {error:?}"));
        assert_eq!(
            generated.len(),
            expected.len(),
            "{name}: instrumented byte length",
        );
        assert!(
            generated == expected,
            "{name}: first differing byte {:?}",
            generated.iter().zip(&expected).position(|(rust, go)| rust != go),
        );
        let actual_hash = std::format!("{:x}", Sha3_256::digest(&generated));
        assert_eq!(actual_hash, expectation, "{name}: pinned SHA3-256");
        count += 1;
        println!("{name}\t{}\t{actual_hash}", generated.len());
    }
    assert!(count > 0, "parity manifest must contain at least one accepted fixture");
    println!("{count} byte-identical fixture outputs, {rejected} matching rejections");
}

#[test]
#[ignore = "requires the six archived Native Go lifecycle inputs and claims"]
fn lifecycle_claims_match_go() {
    let root = PathBuf::from(env::var_os("ZENO_SP1_REPLAY_FIXTURES").expect("lifecycle fixtures"));
    let mut count = 0;
    for prefix in ["lifecycle", "consumed-deployment"] {
        for (range, bounds) in [("full", "[0,17)"), ("staging", "[0,3)"), ("resume", "[3,17)")] {
            let name = std::format!("{prefix}-{range}");
            let witness = fs::read(root.join(std::format!("{name}.witness"))).expect("Go witness");
            let expected = fs::read(root.join(std::format!("{name}.public"))).expect("Go claim");
            assert_eq!(expected.len(), 540, "{name}: claim length");
            let actual = crate::replay_batch(&witness, b"admission-fixture")
                .unwrap_or_else(|error| panic!("{name}: {error:?}"));
            assert_eq!(actual, expected, "{name}: complete claim");
            count += 1;
            println!("{name}\t{bounds}\t{} bytes", actual.len());
        }
    }
    println!("{count} byte-identical lifecycle claims");
}
