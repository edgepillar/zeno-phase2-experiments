import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import type { HeliosSourceProfile } from "./helios-source-journal.mts";
import { encodeHeliosVerifierPolicy, verifyHeliosStorageObservation, verifyHeliosVerifierReceipt } from "./helios-source-journal.mts";
import { createSp1V61HeliosBackends } from "./sp1-plonk/helios-backend.mts";
import { encodeNativeRegisteredProof } from "./sp1-plonk/native-registered-verifier.mts";

const hashes = new Map([
    ["current/execution-header", "52f18b1afe4f644598cb95dbbf09c45a1d705554e8f6651ad3119186b4385eb8"],
    ["current/light-client", "51906f969b6b090b8c386c5a90d21d7d606804fd3713a1c307941bac9ad4d52b"],
    ["transition/execution-header", "f09ecdc9991c977b9971a1e1b86053a8acc49fad032d9588fd824d3ef1a6c3d2"],
    ["transition/light-client", "06336945fd4fbb10e37b766064697721a09c13b644340bd31d4814ed2b34a903"],
]);
const fixturePath = new URL("./sp1-plonk/v681-wrapper-replay/helios-frames.txt", import.meta.url);
const fixtureLines = readFileSync(fixturePath, "utf8").trimEnd().split("\n");
const forks = ["genesis", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas"] as const;
const sha256 = (value: Uint8Array) => createHash("sha256").update(value).digest("hex");
const registryId = "23".repeat(32);
const verifier = { registryId, programVKey: "34".repeat(32) };
const proof = Buffer.from("synthetic authenticated receipt backend");

function readFixture(line: string) {
    const [label, policyHex, frameHash, frameHex] = line.split(" ");
    const policy = Buffer.from(policyHex, "hex");
    const frame = Buffer.from(frameHex, "hex");
    const digest = hashes.get(label);
    assert.ok(digest);
    assert.equal(sha256(policy), digest);
    assert.equal(sha256(frame), frameHash);

    const profile: HeliosSourceProfile = {
        genesisValidatorsRoot: policy.toString("hex", 37, 69),
        forks: Object.fromEntries(forks.map((name, index) => {
            const offset = 69 + 12 * index;
            return [name, { epoch: policy.readBigUInt64BE(offset), version: policy.toString("hex", offset + 8, offset + 12) }];
        })) as HeliosSourceProfile["forks"],
    };
    const source = {
        mode: label.endsWith("/light-client") ? "light-client" as const : "execution-header" as const,
        programVKey: policy.toString("hex", 5, 37),
        maxStorageSlots: policy[253],
        profile,
    };
    const checkpoint = {
        slot: policy.readBigUInt64BE(165),
        beaconRoot: policy.toString("hex", 173, 205),
        syncCommitteeRoot: policy.toString("hex", 205, 237),
    };
    const window = { earliest: policy.readBigUInt64BE(237), latest: policy.readBigUInt64BE(245) };
    const receipt = Buffer.concat([Buffer.from("ZHR1"), Buffer.from(digest, "hex"), frame]);
    return { source, checkpoint, window, receipt, policy, frame, label };
}

const fixtures = fixtureLines.map(readFixture);

test("R7 encodes the four frozen Rust policies and consumes the matching authenticated receipt layouts", async () => {
    assert.equal(fixtures.length, hashes.size);
    assert.equal(new Set(fixtures.map(({ label }) => label)).size, hashes.size);
    for (const { source, checkpoint, window, receipt, policy, frame } of fixtures) {
        assert.deepEqual(encodeHeliosVerifierPolicy(source, checkpoint, window), policy);
        const backends = new Map([[registryId, (key: string, bytes: Uint8Array) => {
            assert.equal(key, verifier.programVKey);
            assert.equal(bytes, proof);
            return receipt;
        }]]);
        const result = await verifyHeliosVerifierReceipt(proof, verifier, source, checkpoint, window, backends);
        assert.equal(result.registryId, registryId);
        assert.equal(result.expectedCurrentSlot, frame.readBigUInt64BE(133));
        assert.equal(result.journal.mode, source.mode);
        assert.deepEqual(result.journal.previous, checkpoint);
        assert.equal(result.journal.finalized.slot, frame.readBigUInt64BE(141 + 4 * 32 + 24));
        assert.equal(result.journal.storageSlots.length, 1);
    }
});

test("R7 requires the full registered verifier guest identity and successful backend authentication", async () => {
    const { source, checkpoint, window } = fixtures[0];
    const rejected = new Map([[registryId, (key: string) => {
        assert.equal(key, verifier.programVKey);
        throw new Error("Verifier guest proof rejected");
    }]]);
    await assert.rejects(verifyHeliosVerifierReceipt(proof, verifier, source, checkpoint, window, rejected), /proof rejected/);
    const alternate = { ...verifier, registryId: registryId.slice(0, 8) + "45".repeat(28) };
    await assert.rejects(verifyHeliosVerifierReceipt(proof, alternate, source, checkpoint, window, rejected), /No backend/);
    await assert.rejects(verifyHeliosVerifierReceipt(proof, { ...verifier, programVKey: "00".repeat(32) },
        source, checkpoint, window, rejected), /Empty Helios verifier guest program/);
});

test("R7 matches the authenticated policy to the selected checkpoint, source and window", async () => {
    const { source, checkpoint, window, receipt } = fixtures[0];
    const backend = new Map([[registryId, () => receipt]]);
    const alternate = { ...source, programVKey: fixtures[1].source.programVKey };
    await assert.rejects(verifyHeliosVerifierReceipt(proof, verifier, source, fixtures[2].checkpoint, window, backend), /accepted policy/);
    await assert.rejects(verifyHeliosVerifierReceipt(proof, verifier, alternate, checkpoint, window, backend), /accepted policy/);
    await assert.rejects(verifyHeliosVerifierReceipt(proof, verifier, source, checkpoint, { ...window, latest: window.latest + 1n }, backend), /accepted policy/);
    assert.throws(() => encodeHeliosVerifierPolicy({ ...source, maxStorageSlots: 16 }, checkpoint, window), /storage slot limit/);
});

test("R7 requires canonical receipt framing and a complete source frame", async () => {
    const { source, checkpoint, window, receipt, frame } = fixtures[0];
    const read = (publicValues: Uint8Array) => verifyHeliosVerifierReceipt(proof, verifier, source, checkpoint, window,
        new Map([[registryId, () => publicValues]]));
    await assert.rejects(read(receipt.subarray(0, 35)), /receipt size/);
    await assert.rejects(read(Buffer.alloc(2_098)), /receipt size/);
    await assert.rejects(read(frame), /receipt tag/);
    await assert.rejects(read(receipt.subarray(0, -1)), /journal length/);
});

const publishedProofPath = process.env.SP1_PLONK_FIXTURE;
const publishedKeyPath = process.env.SP1_PLONK_KEY;

test("R7 carries maximum canonical receipts through the native verifier request", {
    skip: publishedProofPath && publishedKeyPath ? false : "Supply SP1_PLONK_FIXTURE and SP1_PLONK_KEY",
}, async () => {
    assert(publishedProofPath && publishedKeyPath);
    const publishedFixture = readFileSync(publishedProofPath);
    assert.equal(sha256(publishedFixture), "e27f39ff21309ab408ab7a094c40d0ec0d286baa60c279d16302d1c9e1cb3d16");
    const wrappedProof = Buffer.from(JSON.parse(publishedFixture.toString()).proofBytes.slice(2), "hex");
    const key = readFileSync(publishedKeyPath);
    assert.equal(sha256(key), "5a093a2fcb46394f5cadfe55c44d4d572fad9cec7aeb38026b0278322ef07fac");
    const registryPayload = Buffer.concat([Buffer.of(1), wrappedProof.subarray(36, 68), key]);
    const registryId = createHash("sha3-256").update("zeno:validity-verifier:v1\0").update(registryPayload).digest("hex");
    const wrapper = { registryId, registryPayload };
    const registeredGuest = { registryId, programVKey: "006ee82b6e69f0b593ee961de7cf42fbad94c2e232f5ebb182f1cd0bb620ecdc" };

    const scenarios = [
        { fixture: fixtures[1], abiBytes: 384, storageSlots: 16, receiptBytes: 2_097 },
        { fixture: fixtures[0], abiBytes: 448, storageSlots: 15, receiptBytes: 2_065 },
    ];
    for (const { fixture, abiBytes, storageSlots, receiptBytes } of scenarios) {
        const { source, checkpoint, window, frame } = fixture;
        const expandedPolicy = { ...source, maxStorageSlots: storageSlots };
        const encoded = encodeHeliosVerifierPolicy(expandedPolicy, checkpoint, window);
        const prefix = Buffer.from(frame.subarray(0, 141 + abiBytes));
        prefix.writeBigUInt64BE(BigInt(storageSlots), prefix.length - 8);
        const slots = Buffer.alloc(storageSlots * 96);
        for (let index = 0; index < storageSlots; index++) {
            slots[index * 96 + 31] = index;
            slots[index * 96 + 63] = index + 1;
        }
        const receipt = Buffer.concat([Buffer.from("ZHR1"), Buffer.from(sha256(encoded), "hex"), prefix, slots]);
        assert.equal(receipt.length, receiptBytes);
        let requests = 0;
        const backends = createSp1V61HeliosBackends(wrapper, receipt, (request) => {
            requests += 1;
            assert.equal(Buffer.from(request.programVKey).toString("hex"), registeredGuest.programVKey);
            const wire = encodeNativeRegisteredProof(request);
            assert(Buffer.byteLength(wire) <= 51 * 1024);
            assert.deepEqual(Buffer.from(JSON.parse(wire).publicValues, "base64"), receipt);
            return true; // Transport test. The published proof supplies a release wrapper header.
        });
        const result = await verifyHeliosVerifierReceipt(wrappedProof, registeredGuest, expandedPolicy, checkpoint, window, backends);
        assert.equal(requests, 1);
        assert.equal(result.journal.storageSlots.length, storageSlots);
    }
});

test("R7 retains the selected pre-state across verifier guest authentication", async () => {
    const { source, checkpoint, window, receipt } = fixtures[0];
    const accepted = { ...checkpoint };
    const selectedWindow = { ...window };
    const result = await verifyHeliosVerifierReceipt(proof, verifier, source, accepted, selectedWindow, new Map([[registryId, () => {
        accepted.slot += 32n;
        selectedWindow.latest += 32n;
        return receipt;
    }]]));
    assert.deepEqual(result.journal.previous, checkpoint);
});

function fixtureStorageFact(frame: Buffer, mode: "light-client" | "execution-header") {
    const firstSlot = 141 + (mode === "light-client" ? 384 : 448);
    return {
        key: frame.toString("hex", firstSlot, firstSlot + 32),
        value: frame.toString("hex", firstSlot + 32, firstSlot + 64),
        contractAddress: frame.toString("hex", firstSlot + 76, firstSlot + 96),
    };
}

test("R7 binds a selected storage observation to the authenticated checkpoint update", async () => {
    for (const fixture of fixtures) {
        const { source, checkpoint, window, receipt, frame, policy } = fixture;
        const expected = fixtureStorageFact(frame, source.mode);
        const backends = new Map([[registryId, (program: string) => {
            assert.equal(program, verifier.programVKey);
            return receipt;
        }]]);
        const result = await verifyHeliosStorageObservation(proof, verifier, source, checkpoint, window, expected, backends);

        assert.deepEqual(result.observation, expected);
        assert.deepEqual(result.previous, checkpoint);
        assert.equal(result.finalized.slot, frame.readBigUInt64BE(293));
        assert.equal(result.finalized.beaconRoot, frame.toString("hex", 301, 333));
        const committeeOffset = source.mode === "light-client" ? 397 : 461;
        assert.equal(result.finalized.syncCommitteeRoot, frame.toString("hex", committeeOffset, committeeOffset + 32));
        assert.equal(result.nextSyncCommitteeRoot, frame.toString("hex", committeeOffset + 32, committeeOffset + 64));
        assert.equal(result.executionBlockNumber, frame.readBigUInt64BE(389));
        assert.equal(result.executionStateRoot, frame.toString("hex", 333, 365));
        assert.equal(result.expectedCurrentSlot, frame.readBigUInt64BE(133));
        assert.equal(result.policySha256, sha256(policy));
        assert.equal(result.receiptSha256, sha256(receipt));
        assert.equal(result.registryId, registryId);
        assert.equal(result.programVKey, verifier.programVKey);
    }
});

test("R7 requires the expected contract, storage key and value in the verified journal", async () => {
    const { source, checkpoint, window, receipt, frame } = fixtures[0];
    const expected = fixtureStorageFact(frame, source.mode);
    const backends = new Map([[registryId, () => receipt]]);
    const read = (fact: typeof expected) =>
        verifyHeliosStorageObservation(proof, verifier, source, checkpoint, window, fact, backends);
    await assert.rejects(read({ ...expected, contractAddress: "ff".repeat(20) }), /one matching Helios storage observation/);
    await assert.rejects(read({ ...expected, key: "ff".repeat(32) }), /one matching Helios storage observation/);
    await assert.rejects(read({ ...expected, value: "ff".repeat(32) }), /storage value differs/);
    await assert.rejects(read({ ...expected, key: "00" }), /Invalid Helios storage key/);
});

test("R7 requires an unambiguous observation for the selected contract and storage key", async () => {
    const { source, checkpoint, window, frame } = fixtures[0];
    const expected = fixtureStorageFact(frame, source.mode);
    const expanded = { ...source, maxStorageSlots: 2 };
    const twoSlots = Buffer.concat([frame, frame.subarray(-96)]);
    twoSlots.writeBigUInt64BE(2n, 141 + 448 - 8);
    const digest = sha256(encodeHeliosVerifierPolicy(expanded, checkpoint, window));
    const authenticated = Buffer.concat([Buffer.from("ZHR1"), Buffer.from(digest, "hex"), twoSlots]);
    const backends = new Map([[registryId, () => authenticated]]);
    await assert.rejects(verifyHeliosStorageObservation(proof, verifier, expanded, checkpoint, window, expected, backends),
        /one matching Helios storage observation/);
});

test("R7 retains the expected observation over the proof backend call", async () => {
    const { source, checkpoint, window, receipt, frame } = fixtures[0];
    const expected = fixtureStorageFact(frame, source.mode);
    const accepted = { ...expected };
    const backends = new Map([[registryId, () => {
        accepted.value = "ff".repeat(32);
        return receipt;
    }]]);
    const result = await verifyHeliosStorageObservation(proof, verifier, source, checkpoint, window, accepted, backends);
    assert.deepEqual(result.observation, expected);
});
