import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { decodeHeliosJournal } from "./helios-journal.mts";
import type { HeliosJournal, HeliosJournalMode } from "./helios-journal.mts";

const transcriptPath = process.argv[2];
assert.ok(transcriptPath, "Supply the transcript from the released Helios guest executions");
const text = readFileSync(transcriptPath, "utf8");
const rows = [...text.matchAll(/^R7_RELEASE_JOURNAL (current|transition) (light-client|execution-header) ([\da-f]+)$/gm)];
assert.equal(rows.length, 4);

const seen = new Map<string, Map<HeliosJournalMode, HeliosJournal>>();
const expectedSlots = { current: [379_968n, 380_480n], transition: [49_120n, 56_416n] };
for (const [, name, modeLabel, hex] of rows) {
    assert.ok(name === "current" || name === "transition");
    assert.ok(modeLabel === "light-client" || modeLabel === "execution-header");
    assert.equal(hex.length % 2, 0);
    const bytes = Buffer.from(hex, "hex");
    const journal = decodeHeliosJournal(modeLabel, bytes, 16);
    assert.deepEqual([journal.previous.slot, journal.finalized.slot], expectedSlots[name]);
    assert.ok(journal.storageSlots.length > 0);
    const pair = seen.get(name) ?? new Map();
    assert.ok(!pair.has(modeLabel));
    pair.set(modeLabel, journal);
    seen.set(name, pair);
    console.log("R7_RELEASE_RESULT " + JSON.stringify({
        fixture: name, mode: modeLabel, bytes: bytes.length, previous: Number(journal.previous.slot),
        finalized: Number(journal.finalized.slot), storage_slots: journal.storageSlots.length,
        abi_sha256: createHash("sha256").update(bytes).digest("hex"),
    }));
}

for (const pair of seen.values()) {
    const light = pair.get("light-client");
    const header = pair.get("execution-header");
    assert.ok(light && header && header.mode === "execution-header");
    assert.deepEqual(light.previous, header.previous);
    assert.deepEqual(light.finalized, header.finalized);
    assert.equal(light.nextSyncCommitteeRoot, header.nextSyncCommitteeRoot);
    assert.equal(light.executionStateRoot, header.executionStateRoot);
    assert.equal(light.executionBlockNumber, header.executionBlockNumber);
    assert.deepEqual(light.storageSlots, header.storageSlots);
    assert.notEqual(header.executionBlockHash, "00".repeat(32));
    assert.notEqual(header.executionReceiptsRoot, "00".repeat(32));
}
