import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { test } from "node:test";
import type { HeliosJournalMode } from "./helios-journal.mts";
import { encodeHeliosSourceProfile, verifySourceBoundHeliosJournal } from "./helios-source-journal.mts";
import type { AuthenticateHeliosProof, HeliosSourceProfile } from "./helios-source-journal.mts";

const profile: HeliosSourceProfile = {
    genesisValidatorsRoot: "4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
    forks: {
        genesis: { epoch: 0n, version: "00000000" },
        altair: { epoch: 74_240n, version: "01000000" },
        bellatrix: { epoch: 144_896n, version: "02000000" },
        capella: { epoch: 194_048n, version: "03000000" },
        deneb: { epoch: 269_568n, version: "04000000" },
        electra: { epoch: 364_032n, version: "05000000" },
        fulu: { epoch: 411_392n, version: "06000000" },
        gloas: { epoch: (1n << 64n) - 1n, version: "07000000" },
    },
};
// Independently encoded from the pinned Helios preset with Python struct.pack.
const profileFixture = Buffer.from([
    profile.genesisValidatorsRoot,
    "000000000000000000000000", "000000000001220001000000", "000000000002360002000000", "000000000002f60003000000",
    "0000000000041d0004000000", "0000000000058e0005000000", "000000000006470006000000", "ffffffffffffffff07000000",
].join(""), "hex");
const previous = { slot: 15_771_520n, beaconRoot: "11".repeat(32), syncCommitteeRoot: "22".repeat(32) };
const finalizedSlot = 15_771_552n;
const currentSlot = 15_771_616n;
const window = { earliest: 15_771_584n, latest: currentSlot };
const programVKey = "66".repeat(32);
const registryId = "71".repeat(32);
const nextRegistryId = "71".repeat(4) + "72".repeat(28);
const blockHash = "77".repeat(32);
const proof = Buffer.from("synthetic backend input");
const word = (value: bigint) => value.toString(16).padStart(64, "0");

function policy(mode: HeliosJournalMode = "execution-header") {
    return { programVKey, registryId, mode, profile, maxStorageSlots: 2 };
}

function backend(authenticate: AuthenticateHeliosProof, id = registryId) {
    return new Map([[id, authenticate]]);
}

interface FixtureSlot { key: string; value: string; address: string }
function innerJournal(
    mode: HeliosJournalMode, stateRoot = "aa".repeat(32), receiptsRoot = "bb".repeat(32), slots: FixtureSlot[] = [],
    anchor = previous, successorSlot = finalizedSlot, executionHash = blockHash,
) {
    const execution = mode === "execution-header" ? [executionHash, receiptsRoot] : [];
    const fields = [word(32n), anchor.beaconRoot, word(anchor.slot), anchor.syncCommitteeRoot, word(successorSlot),
        "33".repeat(32), stateRoot, word(26_531_495n), ...execution, "44".repeat(32), "55".repeat(32),
        word(BigInt(10 + execution.length) * 32n), word(BigInt(slots.length))];
    for (const { key, value, address } of slots) fields.push(key, value, address.padStart(64, "0"));
    return Buffer.from(fields.join(""), "hex");
}

function frame(mode: HeliosJournalMode = "execution-header", slot = currentSlot, journal = innerJournal(mode)) {
    const time = Buffer.alloc(8);
    time.writeBigUInt64BE(slot);
    return Buffer.concat([Buffer.from("ZHP1"), Buffer.of(mode === "light-client" ? 0 : 1), profileFixture, time, journal]);
}

test("R7 matches the exact consensus profile with all eight forks and an inactive Gloas", () => {
    const encoded = encodeHeliosSourceProfile(profile);
    assert.deepEqual(encoded, profileFixture);
    assert.equal(encoded.length, 128);
    assert.equal(createHash("sha256").update(encoded).digest("hex"), "30aad138505255ffa6627d6a71e3f924951aad96e9119ab1eaf14456675ffe0d");
});

test("R7 checks fixed field widths and uint64 epochs before invoking the proof verifier", async () => {
    const invalid = { ...profile, forks: { ...profile.forks, fulu: { ...profile.forks.fulu, epoch: 1n << 64n } } };
    const unexpected = backend(() => assert.fail("Unexpected proof verification"));
    await assert.rejects(verifySourceBoundHeliosJournal(proof, { ...policy(), profile: invalid }, previous, window, unexpected), /fulu epoch/);
    await assert.rejects(verifySourceBoundHeliosJournal(proof, { ...policy(), programVKey: "11" }, previous, window, unexpected), /program verification key/);
    assert.throws(() => encodeHeliosSourceProfile({ ...profile, genesisValidatorsRoot: "00" }), /genesis validators root/);
});

test("R7 supplies the registered verification key to the backend for both public value layouts", async () => {
    for (const mode of ["light-client", "execution-header"] as const) {
        const publicValues = frame(mode);
        assert.equal(publicValues.length, mode === "light-client" ? 525 : 589);
        const result = await verifySourceBoundHeliosJournal(proof, policy(mode), previous, window, backend(async (selected, input) => {
            assert.equal(selected, programVKey);
            assert.equal(input, proof);
            return publicValues;
        }));
        assert.equal(result.expectedCurrentSlot, currentSlot);
        assert.equal(result.journal.mode, mode);
        assert.equal(result.journal.finalized.slot, finalizedSlot);
    }
});

test("R7 selects a backend by the full registered wrapper ID with the same program key", async () => {
    const selected: string[] = [];
    const backends = new Map([registryId, nextRegistryId].map((id) => [id, (key: string, bytes: Uint8Array) => {
        assert.equal(key, programVKey);
        assert.equal(bytes, proof);
        selected.push(id);
        return frame();
    }]));
    for (const id of [registryId, nextRegistryId]) {
        const result = await verifySourceBoundHeliosJournal(proof, { ...policy(), registryId: id }, previous, window, backends);
        assert.equal(result.registryId, id);
        assert.equal(result.journal.finalized.slot, finalizedSlot);
    }
    await assert.rejects(verifySourceBoundHeliosJournal(proof, { ...policy(), registryId: "73".repeat(32) },
        previous, window, backends), /No backend for the registered Helios wrapper/);
    await assert.rejects(verifySourceBoundHeliosJournal(proof, { ...policy(), registryId: "71" },
        previous, window, backends), /wrapper registry ID/);
    assert.deepEqual(selected, [registryId, nextRegistryId]);
});

test("R7 requires authenticated source framing and the registered public value layout", async () => {
    await assert.rejects(verifySourceBoundHeliosJournal(proof, policy(), previous, window, backend(() => innerJournal("execution-header"))), /source journal/);
    await assert.rejects(verifySourceBoundHeliosJournal(proof, policy(), previous, window, backend(() => frame("light-client"))), /registered mode/);
    await assert.rejects(verifySourceBoundHeliosJournal(proof, policy(), previous, window, backend(() => { throw new Error("verification failed"); })), /verification failed/);
});

test("R7 compares the published genesis and every fork field with the registered profile", async () => {
    for (const offset of [5, 5 + 32 + 12 * 6, 5 + 32 + 12 * 7 + 11]) {
        const output = frame();
        output[offset] ^= 1;
        await assert.rejects(verifySourceBoundHeliosJournal(proof, policy(), previous, window, backend(() => output)), /registered configuration/);
    }
});

test("R7 bounds the guest's authenticated verification slot and finalized progress", async () => {
    for (const slot of [window.earliest - 1n, window.latest + 1n]) {
        await assert.rejects(verifySourceBoundHeliosJournal(proof, policy(), previous, window, backend(() => frame("execution-header", slot))), /outside the accepted window/);
    }
    await assert.rejects(verifySourceBoundHeliosJournal(proof, policy(), previous, { ...window, earliest: previous.slot },
        backend(() => frame("execution-header", finalizedSlot - 1n))), /exceeds the authenticated verification slot/);
});

test("R7 retains the accepted checkpoint across the proof verification call", async () => {
    const checkpoint = { ...previous };
    await verifySourceBoundHeliosJournal(proof, policy(), checkpoint, window, backend(async () => {
        checkpoint.slot += 32n;
        return frame();
    }));
    await assert.rejects(verifySourceBoundHeliosJournal(proof, policy(), checkpoint, window, backend(() => frame())), /pinned checkpoint/);
});
