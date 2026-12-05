import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { electionSlotAt, loadGoElectionPermutation, replayElectionSchedule } from "./election-schedule.mts";
import { computeV1StateProjectionRoot, replayElectionRosterFromState } from "./election-state-projection.mts";

const clock = { chainIdentifier: 100n, genesisTime: 1000n, tickSeconds: 300n };
const limits = { maxLeaves: 20, maxBytes: 8192 };
const pillarStorage = Buffer.from("0301b3b6e5adcb4c127ffd198c6318c6318c6318c604", "hex");
const balanceStorage = Buffer.from("14e66318c6318c6318c6", "hex");

function address(label: number): Buffer {
    return Buffer.concat([Buffer.of(0), Buffer.alloc(19, label)]);
}

function word(value: bigint): Buffer {
    const bytes = Buffer.alloc(32);
    bytes.writeBigUInt64BE(value, 24);
    return bytes;
}

function nameWords(name: string): Buffer[] {
    const data = Buffer.alloc(32);
    const size = data.write(name, "ascii");
    return [word(BigInt(size)), data];
}

function registration(name: string, label: number, revokedAt = 0n) {
    const producer = Buffer.concat([Buffer.alloc(12), address(label)]);
    const nameKey = createHash("sha3-256").update(name, "ascii").digest();
    return {
        key: Buffer.concat([pillarStorage, Buffer.of(1), nameKey]),
        value: Buffer.concat([
            word(10n * 32n), producer, producer, producer, word(15_000n), word(1000n), word(revokedAt),
            word(0n), word(0n), word(1n), ...nameWords(name),
        ]),
    };
}

function delegation(label: number, name: string) {
    return {
        key: Buffer.concat([pillarStorage, Buffer.of(4), address(label)]),
        value: Buffer.concat([word(32n), ...nameWords(name)]),
    };
}

function balance(label: number, amount: bigint) {
    return {
        key: Buffer.concat([Buffer.of(3), address(label), Buffer.of(3), balanceStorage]),
        value: word(amount),
    };
}

function cutoffHeaders(tick: bigint, height: bigint, root: Buffer) {
    const cutoff = clock.genesisTime + (tick - 1n) * clock.tickSeconds;
    const before = {
        chainIdentifier: clock.chainIdentifier, height, timestamp: cutoff - 10n,
        hash: height.toString(16).padStart(64, "0"), previousHash: "01".repeat(32),
        version: 3, stateRoot: root.toString("hex"),
    };
    const successor = {
        ...before, height: height + 1n, timestamp: cutoff,
        hash: (height + 1n).toString(16).padStart(64, "0"), previousHash: before.hash,
    };
    return [before, successor] as const;
}

function pinnedPermutation() {
    const file = process.env.GO_RAND_SOURCE;
    assert.ok(file, "Set GO_RAND_SOURCE to the pinned Go 1.25.14 math/rand/rng.go");
    return loadGoElectionPermutation(readFileSync(file));
}

test("R6 opens two V1 cutoff projections and schedules all 60 slots", { skip: !process.env.GO_RAND_SOURCE }, (t) => {
    const newPermutation = pinnedPermutation();
    const firstRows = [
        registration("alpha", 10), registration("beta", 11), registration("gamma", 12),
        delegation(1, "alpha"), delegation(2, "beta"), delegation(3, "alpha"),
        balance(1, 16n), balance(2, 5n), balance(3, 7n),
    ];
    const secondRows = [
        registration("alpha", 10), registration("beta", 13), registration("gamma", 12, 1550n),
        delegation(1, "alpha"), delegation(2, "beta"), delegation(3, "beta"),
        balance(1, 12n), balance(2, 9n), balance(3, 7n),
    ];
    const rounds = [
        { tick: 2n, height: 30n, rows: firstRows, expected: [["alpha", 10, 23n], ["beta", 11, 5n], ["gamma", 12, 0n]] },
        { tick: 3n, height: 60n, rows: secondRows, expected: [["beta", 13, 16n], ["alpha", 10, 12n]] },
    ] as const;

    for (const { tick, height, rows, expected } of rounds) {
        const root = computeV1StateProjectionRoot(rows, limits);
        const pair = cutoffHeaders(tick, height, root);
        const roster = replayElectionRosterFromState(clock, tick, ...pair, rows, limits);
        assert.deepEqual(roster.map(({ name, producingAddress, weightBaseUnits }) => [name, producingAddress, weightBaseUnits]),
            expected.map(([name, label, weight]) => [name, address(label).toString("hex"), weight]));
        const schedule = replayElectionSchedule(height, roster, newPermutation);
        assert.equal(schedule.length, 30);
        for (const [name, label] of expected) {
            const assigned = schedule.filter((producer) => producer.name === name);
            assert.equal(assigned.length, 30 / expected.length);
            assert.ok(assigned.every((producer) => producer.producingAddress === address(label).toString("hex")));
        }
        for (let slot = 0; slot < 30; slot++) {
            const timestamp = clock.genesisTime + tick * clock.tickSeconds + BigInt(slot) * 10n;
            assert.deepEqual(electionSlotAt(clock.genesisTime, timestamp), { tick, slot });
        }
    }
    t.diagnostic("R6_PROJECTION_TICKS 2 60");
});

test("R6 matches seven consecutive permutations from the pinned Go stream", { skip: !process.env.GO_RAND_SOURCE }, () => {
    const permutation = pinnedPermutation()(0n);
    assert.deepEqual([0, 1, 5, 8, 9, 10, 16].map(permutation), [
        [], [0], [0, 4, 1, 3, 2], [3, 1, 0, 4, 7, 5, 2, 6], [5, 0, 3, 6, 7, 4, 2, 1, 8],
        [4, 5, 0, 2, 6, 9, 3, 1, 8, 7], [14, 2, 0, 8, 3, 5, 13, 12, 1, 4, 6, 7, 11, 9, 15, 10],
    ]);
});

test("R6 fills the 30 slots from the ranked and remaining pools", { skip: !process.env.GO_RAND_SOURCE }, () => {
    const roster = Array.from({ length: 31 }, (_, index) => ({
        name: String(index), producingAddress: address(index + 1).toString("hex"), weightBaseUnits: 1000n - BigInt(index),
    }));
    const permutation = pinnedPermutation();
    const schedule = replayElectionSchedule(1n, roster, permutation);
    assert.equal(schedule.length, 30);
    assert.equal(new Set(schedule).size, 30);
    assert.ok(schedule.includes(roster[30]));
    assert.notDeepEqual(schedule, replayElectionSchedule(2n, roster, permutation));
});

function projectionKey(kind: number, index: number): Buffer {
    const key = Buffer.alloc(30);
    key[0] = 3;
    key[21] = kind;
    key.writeBigUInt64BE(BigInt(index % 257), 13);
    key.writeBigUInt64BE(BigInt(index), 22);
    return key;
}

test("R6 matches the retained Go projection root for all 16,385 fixture rows", () => {
    // Recreate the included rows from the pinned native projection command test.
    const rows = Array.from({ length: 16_384 }, (_, index) => {
        const isStorage = index % 2 !== 0;
        const value = Buffer.alloc(isStorage ? [64, 256, 1024][Math.floor(index / 2) % 3] : 8);
        for (let offset = 0; offset < value.length; offset += 8) value.writeBigUInt64BE(BigInt(index + 1), offset);
        return { key: projectionKey(isStorage ? 4 : 3, index), value };
    });
    rows[0].value = Buffer.from("replaced");
    rows.push({ key: projectionKey(4, 16_387), value: Buffer.from("new value") });
    const transcript = createHash("sha256");
    const size = Buffer.alloc(8);
    let valueBytes = 0;
    for (const { key, value } of rows.sort((a, b) => Buffer.compare(a.key, b.key))) {
        for (const field of [key, value]) {
            size.writeBigUInt64BE(BigInt(field.length));
            transcript.update(size).update(field);
        }
        valueBytes += value.length;
    }
    assert.equal(valueBytes, 3_734_985);
    assert.equal(transcript.digest("hex"), "af4f12bbaf92a779d8955c37bfb4bd4acfc2b9674bf576e6201d9d3488d1dc19");
    assert.equal(computeV1StateProjectionRoot(rows, { maxLeaves: rows.length, maxBytes: valueBytes + rows.length * 30 }).toString("hex"),
        "70f8c4d423ad168fbe26cbbef07dee4058a1fe2126e26fff52147a7c51d382cd");
});
