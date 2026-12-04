#[cfg(test)]
mod transitions;

#[cfg(test)]
mod r3;

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};
    use sp1_core_executor::{MinimalExecutorEnum, Program};
    use sp1_primitives::Elf;
    use std::{env, fs, sync::Arc};

    fn read_fixture(prefix: &str, field: &str) -> Vec<u8> {
        let name = format!("{prefix}_{field}");
        let path = env::var_os(&name).unwrap_or_else(|| panic!("Missing fixture {name}"));
        fs::read(path).unwrap_or_else(|_| panic!("Cannot read fixture {name}"))
    }

    fn check_checkpoint_tail(profile: &str, prefix: &str) {
        let elf = Elf::from(read_fixture(prefix, "ELF"));
        let witness = read_fixture(prefix, "WITNESS");
        let expected = read_fixture(prefix, "PUBLIC");
        let expected_digest = read_fixture(prefix, "DIGEST");
        let program = Arc::new(Program::from(&elf).expect("Load pinned guest"));
        let mut executor =
            MinimalExecutorEnum::new_with_limit(program, false, None, Some(256 << 20));
        executor.with_input(&witness);
        while executor.execute_chunk().is_some() {}
        assert_eq!(executor.exit_code(), 0);
        let clock_units = executor.global_clk();
        let actual = executor.into_public_values_stream();
        assert_eq!(actual.as_slice(), expected.as_slice());
        let actual_sha256 = Sha256::digest(&actual);
        let mut wrapper_digest = actual_sha256;
        wrapper_digest[0] &= 0x1f;
        assert_eq!(&wrapper_digest[..], expected_digest.as_slice());
        println!(
            "CHECKPOINT_TAIL_PASS profile={profile} guest_exit=0 clock_units={clock_units} public_bytes={} public_sha256={actual_sha256:x} masked_digest={wrapper_digest:x}",
            actual.len(),
        );
    }

    #[test]
    fn archived_checkpoint_tail_commits_expected_public_values() {
        check_checkpoint_tail("archived", "ZENO_CHECKPOINT");
    }

    #[test]
    #[ignore = "requires the pinned Linux-rebuilt ELF and bound fixture"]
    fn linux_checkpoint_tail_commits_expected_public_values() {
        check_checkpoint_tail("linux-rebuild", "ZENO_LINUX_CHECKPOINT");
    }

    #[test]
    #[ignore = "requires a pinned Linux checkpoint benchmark fixture"]
    fn linux_checkpoint_head_commits_expected_public_values() {
        check_checkpoint_tail("linux-checkpoint-head", "ZENO_LINUX_CHECKPOINT");
    }

    #[test]
    #[ignore = "requires the pinned relocatable ELF and bound fixture"]
    fn relocatable_checkpoint_tail_commits_expected_public_values() {
        check_checkpoint_tail("relocatable", "ZENO_RELOCATABLE");
    }
}
