use std::{env, fmt::Write as _, fs, path::PathBuf, sync::Arc};

use sp1_core_executor::{MinimalExecutorEnum, Program};
use sp1_primitives::Elf;

mod fixture_profile;

fn main() {
    let release = PathBuf::from(env::args_os().nth(1).expect("Trusted Helios checkout"));
    let fixtures = release.join("script/tests/fixtures");
    let source_profile_elf = env::args_os().nth(2).map(PathBuf::from);
    let elf_directory = source_profile_elf.clone().unwrap_or_else(|| release.join("elf"));
    if source_profile_elf.is_some() {
        for (label, name) in [("current", "gloas_current.cbor"), ("transition", "gloas_transition.cbor")] {
            let witness = fs::read(fixtures.join(name)).expect("Read pinned Gloas witness");
            let expected = fixture_profile::source_profile(&witness);
            let mut encoded = String::with_capacity(2 * expected.len());
            for byte in expected {
                write!(&mut encoded, "{byte:02x}").expect("Write expected frame byte");
            }
            println!("R7_EXPECTED_PROFILE {label} {encoded}");
        }
    }

    for (mode, name) in [("light-client", "light_client"), ("execution-header", "execution_header")] {
        let elf = Elf::from(fs::read(elf_directory.join(name)).expect("Read released guest"));
        let program = Arc::new(Program::from(&elf).expect("Decode released guest ELF"));
        for (label, filename) in [("current", "gloas_current.cbor"), ("transition", "gloas_transition.cbor")] {
            let fixture = fs::read(fixtures.join(filename)).expect("Read pinned Gloas witness");
            let mut execution = MinimalExecutorEnum::new(Arc::clone(&program), false, None);
            execution.with_input(&fixture);
            while execution.execute_chunk().is_some() {}
            assert_eq!(execution.exit_code(), 0);
            let clock = execution.global_clk();
            let journal = execution.into_public_values_stream();
            assert!(!journal.is_empty());

            let mut bytes = String::with_capacity(2 * journal.len());
            for byte in journal {
                write!(&mut bytes, "{byte:02x}").expect("Write ABI byte");
            }
            println!("R7_MINIMAL_CLOCK {label} {mode} {clock}");
            println!("R7_RELEASE_JOURNAL {label} {mode} {bytes}");
        }
    }
}
