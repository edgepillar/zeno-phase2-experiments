import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

import { createSp1V61HeliosBackends } from "./helios-backend.mts";
import { encodeNativeRegisteredProof, verifyNativeRegisteredProof } from "./native-registered-verifier.mts";
import { sp1V61VerifierInputs } from "./statement.mts";

const fixtureHash = "e27f39ff21309ab408ab7a094c40d0ec0d286baa60c279d16302d1c9e1cb3d16";
const releaseKeyHash = "5a093a2fcb46394f5cadfe55c44d4d572fad9cec7aeb38026b0278322ef07fac";
const inputWordsHash = "336306f515950be167a7fd68834dc76057d783b5e629de7991e628a500ed172d";

const sha256 = (input: Buffer | string) => createHash("sha256").update(input).digest("hex");

test("the registered TypeScript backend accepts the pinned fixture through the real Go verifier", async () => {
    const fixturePath = process.env.SP1_PLONK_FIXTURE;
    const keyPath = process.env.SP1_PLONK_KEY;
    const verifierPath = process.env.SP1_PLONK_NATIVE_VERIFIER;
    const verifierDigest = process.env.SP1_PLONK_NATIVE_VERIFIER_SHA256;
    const verifierBytes = Number(process.env.SP1_PLONK_NATIVE_VERIFIER_BYTES);
    const moduleProfile = process.env.SP1_PLONK_NATIVE_VERIFIER_MODFILE;
    assert(fixturePath && keyPath && verifierPath && verifierDigest);
    assert(moduleProfile === "go.mod" || moduleProfile === "sp1.mod");
    assert(Number.isSafeInteger(verifierBytes) && verifierBytes > 0);

    const fixtureBytes = readFileSync(fixturePath);
    const key = readFileSync(keyPath);
    assert.equal(fixtureBytes.length, 2_128);
    assert.equal(sha256(fixtureBytes), fixtureHash);
    assert.equal(key.length, 34_368);
    assert.equal(sha256(key), releaseKeyHash);
    const fixture = JSON.parse(fixtureBytes.toString("utf8")) as {
        programVKey: string;
        publicValues: string;
        proofBytes: string;
    };
    const program = fixture.programVKey.slice(2);
    const publicValues = Buffer.from(fixture.publicValues.slice(2), "hex");
    const wrappedProof = Buffer.from(fixture.proofBytes.slice(2), "hex");
    const registryPayload = Buffer.concat([Buffer.of(1), wrappedProof.subarray(36, 68), key]);
    const registryId = createHash("sha3-256").update("zeno:validity-verifier:v1\0").update(registryPayload).digest("hex");
    assert.equal(registryId, "b1a07fecfb131d38e9179b2141199197217074975aba34d1a822c3a9352085f0");
    const registration = { registryPayload, registryId };
    const words = sp1V61VerifierInputs(program, registration, publicValues, wrappedProof);
    assert.equal(words.length, 5);
    assert.equal(sha256(Buffer.concat(words)), inputWordsHash);

    let verifierCalls = 0;
    let requestDigest = "";
    const backend = createSp1V61HeliosBackends(registration, publicValues, (request) => {
        ++verifierCalls;
        assert.deepEqual(request.registryPayload, registryPayload);
        assert.deepEqual(request.programVKey, Buffer.from(program, "hex"));
        assert.deepEqual(request.publicValues, publicValues);
        assert.deepEqual(request.wrappedProof, wrappedProof);
        requestDigest = sha256(encodeNativeRegisteredProof(request));
        return verifyNativeRegisteredProof({
            path: verifierPath, bytes: verifierBytes, sha256: verifierDigest,
        }, request);
    }).get(registryId);
    assert(backend);
    assert.deepEqual(await backend(program, wrappedProof), publicValues);
    assert.equal(verifierCalls, 1);
    console.log("SP1_REGISTERED_RELEASE_PATH " + JSON.stringify({
        moduleProfile,
        node: process.version,
        os: process.platform,
        architecture: process.arch,
        fixtureSha256: fixtureHash,
        releaseKeySha256: releaseKeyHash,
        inputWordsSha256: inputWordsHash,
        wrappedProofSha256: sha256(wrappedProof),
        publicValuesSha256: sha256(publicValues),
        requestSha256: requestDigest,
        verifier: { bytes: verifierBytes, sha256: verifierDigest },
    }));
});
