#[cfg(test)]
mod tests {
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use sp1_verifier::{PLONK_VK_BYTES, PlonkVerifier, VK_ROOT_BYTES};
    use std::{env, fs::File, io::Read};

    const INPUT_WORDS_SHA256: &str =
        "336306f515950be167a7fd68834dc76057d783b5e629de7991e628a500ed172d";

    struct Fixture {
        key: Vec<u8>,
        program: String,
        public_values: [u8; 32],
        wrapped: [u8; 964],
    }

    fn read_pinned(name: &str, len: u64, sha256: &str) -> Vec<u8> {
        let path = env::var_os(name).unwrap_or_else(|| panic!("Missing {name}"));
        let mut bytes = Vec::new();
        File::open(path)
            .unwrap_or_else(|_| panic!("Cannot read {name}"))
            .take(len + 1)
            .read_to_end(&mut bytes)
            .expect("Read pinned release input");
        assert_eq!(bytes.len() as u64, len, "{name} size");
        assert_eq!(hex::encode(Sha256::digest(&bytes)), sha256, "{name} digest");
        bytes
    }

    fn load_fixture() -> Fixture {
        let raw = read_pinned(
            "SP1_PLONK_FIXTURE",
            2128,
            "e27f39ff21309ab408ab7a094c40d0ec0d286baa60c279d16302d1c9e1cb3d16",
        );
        let key = read_pinned(
            "SP1_PLONK_KEY",
            34368,
            "5a093a2fcb46394f5cadfe55c44d4d572fad9cec7aeb38026b0278322ef07fac",
        );
        let json: Value = serde_json::from_slice(&raw).expect("Pinned fixture JSON");
        let read_hex = |name: &str| {
            let raw: &str = json[name].as_str().expect("Fixture hex value");
            hex::decode(raw.strip_prefix("0x").expect("Fixture hex prefix"))
                .expect("Fixture hex body")
        };
        let program = json["programVKey"]
            .as_str()
            .expect("Program key")
            .to_owned();
        let public_values = read_hex("publicValues")
            .try_into()
            .expect("Public values width");
        let wrapped = read_hex("proofBytes")
            .try_into()
            .expect("Wrapped proof width");
        assert_eq!(key.as_slice(), *PLONK_VK_BYTES, "embedded release key");
        Fixture {
            key,
            program,
            public_values,
            wrapped,
        }
    }

    #[test]
    fn official_sp1_verifier_accepts_the_published_wrapper() {
        let fixture = load_fixture();
        PlonkVerifier::verify(
            &fixture.wrapped,
            &fixture.public_values,
            &fixture.program,
            &fixture.key,
        )
        .expect("Published proof passes the release wrapper");
    }

    #[test]
    fn official_sp1_verifier_accepts_the_pinned_sha256_statement() {
        let fixture = load_fixture();
        let program = hex::decode(fixture.program.strip_prefix("0x").expect("Program prefix"))
            .expect("Program key hex")
            .try_into()
            .expect("Program key width");
        let mut public_digest: [u8; 32] = Sha256::digest(fixture.public_values).into();
        public_digest[0] &= 0x1f;
        let exit_code = fixture.wrapped[4..36].try_into().expect("Exit width");
        let root = fixture.wrapped[36..68]
            .try_into()
            .expect("Recursion root width");
        let nonce = fixture.wrapped[68..100].try_into().expect("Nonce width");
        assert_eq!(exit_code, [0; 32]);
        assert_eq!(root, *VK_ROOT_BYTES);
        assert_eq!(&fixture.wrapped[..4], &Sha256::digest(&fixture.key)[..4]);
        let inputs = [program, public_digest, exit_code, root, nonce];
        assert_eq!(
            hex::encode(Sha256::digest(inputs.concat())),
            INPUT_WORDS_SHA256
        );
        PlonkVerifier::verify_gnark_proof(&fixture.wrapped[100..], &inputs, &fixture.key)
            .expect("Published proof passes the SHA-256 statement");
        println!("RELEASE_SHA256_INPUT_WORDS {INPUT_WORDS_SHA256}");
    }
}
