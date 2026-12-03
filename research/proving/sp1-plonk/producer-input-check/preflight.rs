#[cfg(test)]
#[path = "../zeno_shortened_batch.rs"]
mod producer;

#[cfg(test)]
mod tests {
    use crate::producer::{
        RunMode, compressed_receipt, parse_arguments, read_fixture, select_profile,
    };
    use anyhow::Result;
    use sha2::{Digest, Sha256};
    use std::{
        env,
        ffi::{OsStr, OsString},
    };

    fn hash(data: &[u8]) -> Vec<u8> {
        Sha256::digest(data).to_vec()
    }

    fn inputs(profile: &str) -> Vec<OsString> {
        let prefix = format!("ZENO_PRODUCER_{}", profile.replace('-', "_").to_ascii_uppercase());
        ["ELF", "WITNESS", "PUBLIC", "PROGRAM_KEY"]
            .into_iter()
            .map(|name| env::var_os(format!("{prefix}_{name}")).expect("pinned fixture input"))
            .collect()
    }

    fn check_fixture(profile: &str) -> Result<crate::producer::PreparedFixture> {
        let profile = select_profile(Some(OsStr::new(profile)))?;
        let mut args = vec![OsString::from("--check-inputs")];
        args.extend(inputs(profile.name));
        let run = parse_arguments(&args)?;
        assert_eq!(run.mode, RunMode::CheckInputs);
        read_fixture(profile, run.inputs, hash)
    }

    #[test]
    fn accepts_original_cli_arguments_and_archived_default() {
        let args =
            ["elf", "witness", "public", "key", "proof-out", "public-out"].map(OsString::from);
        let run = parse_arguments(&args).unwrap();
        assert_eq!(
            run.inputs.map(|value| value.to_str().unwrap()),
            ["elf", "witness", "public", "key"]
        );
        assert_eq!(
            run.mode,
            RunMode::Plonk([OsStr::new("proof-out"), OsStr::new("public-out")])
        );
        assert_eq!(select_profile(None).unwrap().name, "archived");
    }

    #[test]
    fn accepts_preflight_without_output_paths() {
        let args = ["--check-inputs", "elf", "witness", "public", "key"].map(OsString::from);
        let run = parse_arguments(&args).unwrap();
        assert_eq!(run.mode, RunMode::CheckInputs);
        assert_eq!(run.inputs[3], OsStr::new("key"));
        assert!(parse_arguments(&args[..4]).is_err());
    }

    #[test]
    fn selects_explicit_compressed_stages() {
        let common = ["elf", "witness", "public", "key", "bundle", "receipt"];
        let input = ["bundle", "receipt", "receipt-digest"].map(OsStr::new);
        let run = |flag: &str, tail: &[&str]| {
            std::iter::once(flag)
                .chain(common)
                .chain(tail.iter().copied())
                .map(OsString::from)
                .collect::<Vec<_>>()
        };
        let compress = run("--compressed", &[]);
        let verify = run("--verify-compressed", &["receipt-digest"]);
        let wrap = run(
            "--wrap-compressed",
            &["receipt-digest", "proof-out", "public-out"],
        );
        assert_eq!(
            parse_arguments(&compress).unwrap().mode,
            RunMode::Compress([OsStr::new("bundle"), OsStr::new("receipt")])
        );
        assert_eq!(
            parse_arguments(&verify).unwrap().mode,
            RunMode::VerifyCompressed { input }
        );
        assert_eq!(
            parse_arguments(&wrap).unwrap().mode,
            RunMode::WrapCompressed {
                input,
                outputs: ["proof-out", "public-out"].map(OsStr::new)
            }
        );
        assert!(parse_arguments(&wrap[..wrap.len() - 1]).is_err());
    }

    #[test]
    fn receipt_binds_the_bundle_and_prepared_fixture() {
        let profile = select_profile(None).unwrap();
        let witness = hex::encode(hash(b"witness"));
        let public = b"public claim";
        let program = [5; 32];
        let body = b"serialized proof";
        let receipt = compressed_receipt(profile, &witness, public, &program, body, hash);
        assert!(receipt.contains("profile=archived\n"));
        assert!(receipt.contains("bundle_bytes=16\n"));
        assert!(receipt.ends_with(&format!("bundle_sha256={}\n", hex::encode(hash(body)))));
        let relocatable = select_profile(Some(OsStr::new("relocatable"))).unwrap();
        assert_ne!(
            receipt,
            compressed_receipt(relocatable, &witness, public, &program, body, hash)
        );
        let different_witness = hex::encode(hash(b"other witness"));
        assert_ne!(
            receipt,
            compressed_receipt(profile, &different_witness, public, &program, body, hash)
        );
    }

    #[test]
    fn refuses_an_unknown_profile() {
        assert!(select_profile(Some(OsStr::new("other"))).is_err());
        assert_eq!(
            select_profile(Some(OsStr::new("linux-rebuild"))).unwrap().name,
            "linux-rebuild"
        );
    }

    #[test]
    #[ignore = "requires the pinned archived fixture"]
    fn checks_archived_checkpoint_inputs() -> Result<()> {
        let fixture = check_fixture("archived")?;
        assert_eq!(fixture.elf.len(), 8_516_112);
        assert_eq!(
            (
                fixture.witness.len(),
                fixture.public.len(),
                fixture.program.len()
            ),
            (3144, 636, 32)
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires the pinned relocatable fixture"]
    fn checks_relocatable_checkpoint_inputs() -> Result<()> {
        let fixture = check_fixture("relocatable")?;
        assert_eq!(fixture.elf.len(), 8_515_584);
        assert_eq!(
            (
                fixture.witness.len(),
                fixture.public.len(),
                fixture.program.len()
            ),
            (3144, 636, 32)
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires the pinned Linux rebuild fixture"]
    fn checks_linux_rebuild_checkpoint_inputs() -> Result<()> {
        let fixture = check_fixture("linux-rebuild")?;
        assert_eq!(fixture.elf.len(), 8_517_544);
        assert_eq!(
            (fixture.witness.len(), fixture.public.len(), fixture.program.len()),
            (3144, 636, 32)
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires the pinned relocatable fixture"]
    fn archived_profile_refuses_relocatable_inputs() {
        let mut args = vec![OsString::from("--check-inputs")];
        args.extend(inputs("relocatable"));
        let run = parse_arguments(&args).unwrap();
        assert!(read_fixture(select_profile(None).unwrap(), run.inputs, hash).is_err());
    }
}
