import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import test from "node:test";
import { decodeHeliosJournal, requireHeliosJournalAnchor, type HeliosJournalMode } from "./helios-journal.mts";

const previous = { slot: 49_120n, beaconRoot: "11".repeat(32), syncCommitteeRoot: "22".repeat(32) };
const finalized = { slot: 56_416n, beaconRoot: "33".repeat(32), syncCommitteeRoot: "44".repeat(32) };
const stateRoot = "55".repeat(32);
const blockHash = "66".repeat(32);
const receiptsRoot = "77".repeat(32);
const nextCommittee = "88".repeat(32);
const blockNumber = 51_230n;
const observedStorage = { key: "99".repeat(32), value: "aa".repeat(32), contractAddress: "bb".repeat(20) };
const word = (n: bigint | number) => n.toString(16).padStart(64, "0");

// The slots match the release's fork transition. Roots and proofs are local test values.
function sampleJournal(mode: HeliosJournalMode, slots = [observedStorage]): Buffer {
    const execution = mode === "execution-header" ? [blockHash, receiptsRoot] : [];
    const fields = 10 + execution.length;
    const tuple = [previous.beaconRoot, word(previous.slot), previous.syncCommitteeRoot,
        word(finalized.slot), finalized.beaconRoot, stateRoot, word(blockNumber), ...execution,
        finalized.syncCommitteeRoot, nextCommittee, word(32 * fields), word(slots.length)];
    for (const { key, value, contractAddress } of slots) tuple.push(key, value, contractAddress.padStart(64, "0"));
    return Buffer.from([word(32), ...tuple].join(""), "hex");
}

function replaceWord(bytes: Buffer, position: number, n: bigint): Buffer {
    const copy = Buffer.from(bytes);
    copy.set(Buffer.from(word(n), "hex"), position * 32);
    return copy;
}

test("R7 light-client output carries state storage and omits receipt authority fields", () => {
    const bytes = sampleJournal("light-client");
    assert.equal(bytes.length, 480);
    assert.deepEqual(decodeHeliosJournal("light-client", bytes, 1), {
        mode: "light-client", previous, finalized, nextSyncCommitteeRoot: nextCommittee,
        executionBlockNumber: blockNumber, executionStateRoot: stateRoot, storageSlots: [observedStorage],
    });
});

test("R7 execution-header output binds the block hash and receipts root to the same finalized checkpoint", () => {
    const bytes = sampleJournal("execution-header");
    assert.equal(bytes.length, 544);
    const view = Buffer.concat([Buffer.of(0x01), bytes]).subarray(1);
    assert.deepEqual(decodeHeliosJournal("execution-header", view, 1), {
        mode: "execution-header", previous, finalized, nextSyncCommitteeRoot: nextCommittee,
        executionBlockNumber: blockNumber, executionStateRoot: stateRoot, storageSlots: [observedStorage],
        executionBlockHash: blockHash, executionReceiptsRoot: receiptsRoot,
    });
});

test("R7 mode selection is explicit and the ABI shapes are distinct", () => {
    assert.throws(() => decodeHeliosJournal("execution-header", sampleJournal("light-client"), 1), /ABI offset/);
    assert.throws(() => decodeHeliosJournal("light-client", sampleJournal("execution-header"), 1), /ABI offset/);
});

test("R7 the anchor compares slot, beacon root and current committee", () => {
    const journal = decodeHeliosJournal("execution-header", sampleJournal("execution-header"), 1);
    assert.doesNotThrow(() => requireHeliosJournalAnchor(journal, previous));
    assert.throws(() => requireHeliosJournalAnchor(journal, { ...previous, slot: previous.slot - 1n }), /pinned checkpoint/);
    assert.throws(() => requireHeliosJournalAnchor(journal, { ...previous, beaconRoot: finalized.beaconRoot }), /pinned checkpoint/);
    assert.throws(() => requireHeliosJournalAnchor(journal, { ...previous, syncCommitteeRoot: finalized.syncCommitteeRoot }), /pinned checkpoint/);
});

test("R7 the finalized slot advances at an epoch boundary", () => {
    const bytes = sampleJournal("execution-header");
    assert.throws(() => decodeHeliosJournal("execution-header", replaceWord(bytes, 4, previous.slot), 1), /advance/);
    assert.throws(() => decodeHeliosJournal("execution-header", replaceWord(bytes, 4, finalized.slot - 1n), 1), /epoch checkpoint/);
});

test("R7 the three u64 fields retain precision and reject wider values", () => {
    const bytes = sampleJournal("light-client");
    const large = (1n << 64n) - 1n;
    assert.equal(decodeHeliosJournal("light-client", replaceWord(bytes, 7, large), 1).executionBlockNumber, large);
    for (const position of [2, 4, 7]) {
        assert.throws(() => decodeHeliosJournal("light-client", replaceWord(bytes, position, large + 1n), 1), /uint64/);
    }
});

test("R7 the caller caps storage outputs and the encoded count must match the bytes", () => {
    const bytes = sampleJournal("execution-header");
    assert.throws(() => decodeHeliosJournal("execution-header", bytes, 0), /slot limit exceeded/);
    assert.throws(() => decodeHeliosJournal("execution-header", bytes, -1), /Invalid storage slot limit/);
    assert.throws(() => decodeHeliosJournal("execution-header", replaceWord(bytes, 13, 2n), 2), /length disagrees/);
    assert.throws(() => decodeHeliosJournal("execution-header", Buffer.concat([bytes, Buffer.of(0)]), 1), /length disagrees/);
    assert.deepEqual(decodeHeliosJournal("execution-header", sampleJournal("execution-header", []), 0).storageSlots, []);
});

test("R7 canonical tuple and storage offsets and address padding are required", () => {
    const bytes = sampleJournal("light-client");
    assert.throws(() => decodeHeliosJournal("light-client", replaceWord(bytes, 0, 64n), 1), /ABI offset/);
    assert.throws(() => decodeHeliosJournal("light-client", replaceWord(bytes, 10, 0n), 1), /ABI offset/);
    const nonCanonical = Buffer.from(bytes);
    nonCanonical[nonCanonical.length - 32] = 1;
    assert.throws(() => decodeHeliosJournal("light-client", nonCanonical, 1), /address padding/);
});
