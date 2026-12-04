use std::{env, fmt::Write as _, fs, path::PathBuf, sync::Arc};

use sp1_core_executor::{MinimalExecutorEnum, Program};
use sp1_primitives::Elf;

fn main() {
    let release = PathBuf::from(env::args_os().nth(1).expect("Trusted Helios checkout"));
    let fixtures = release.join("script/tests/fixtures");

    for (mode, name) in [("light-client", "light_client"), ("execution-header", "execution_header")] {
        let elf = Elf::from(fs::read(release.join("elf").join(name)).expect("Read released guest"));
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
