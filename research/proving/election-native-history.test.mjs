import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { test } from "node:test";
import { electionSlotAt, loadGoElectionPermutation, replayElectionSchedule } from "./election-schedule.mts";
import { replayElectionRosterFromState } from "./election-state-projection.mts";

const digest = (...fields) => {
    const hash = createHash("sha3-256");
    for (const field of fields) hash.update(field);
    return hash.digest();
};

function word(value) {
    const wire = Buffer.alloc(8);
    wire.writeBigUInt64BE(BigInt(value));
    return wire;
}

function v3Hash(header) {
    // The synthetic archive uses empty momentum content.
    assert.equal(header.content?.length ?? 0, 0);
    return digest(
        word(header.version), word(header.chainIdentifier), Buffer.from(header.previousHash, "hex"),
        word(header.height), word(header.timestamp), digest(Buffer.from(header.data ?? "", "base64")),
        digest(Buffer.alloc(0)), Buffer.from(header.changesHash, "hex"),
        word(header.nextFusionPrice), word(header.nextWorkPrice), Buffer.from(header.stateRoot, "hex"),
    );
}

function boundary(header) {
    return {
        ...header,
        chainIdentifier: BigInt(header.chainIdentifier),
        height: BigInt(header.height),
        timestamp: BigInt(header.timestamp),
    };
}

test("R6 replays both native cutoff rosters against signed linked momentums", (t) => {
    const path = process.env.R6_HISTORY_EXPORT;
    const goRand = process.env.GO_RAND_SOURCE;
    if (!path || !goRand) {
        t.skip("Set R6_HISTORY_EXPORT and GO_RAND_SOURCE");
        return;
    }
    const file = statSync(path);
    assert.ok(file.isFile() && file.size <= 256 * 1024);
    const data = readFileSync(path);
    const { GenesisTime, BootstrapKey, TrustedFirstHash, Headers, Cutoffs } = JSON.parse(data);
    const clock = { chainIdentifier: 100n, genesisTime: BigInt(GenesisTime), tickSeconds: 300n };
    assert.equal(Headers.length, 119);
    assert.equal(Headers[0].hash, TrustedFirstHash);
    const keys = new Map();
    for (const [i, header] of Headers.entries()) {
        assert.equal(header.version, 3);
        assert.equal(header.chainIdentifier, 100);
        assert.equal(header.height, i + 1);
        if (i > 0) {
            assert.equal(header.previousHash, Headers[i - 1].hash);
            assert.ok(header.timestamp > Headers[i - 1].timestamp);
        }
        const nativeHash = v3Hash(header);
        assert.equal(nativeHash.toString("hex"), header.hash);
        const pub = Buffer.from(header.publicKey, "base64");
        const sig = Buffer.from(header.signature, "base64");
        assert.equal(pub.length, 32);
        assert.equal(sig.length, 64);
        if (!keys.has(header.publicKey)) {
            const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), pub]);
            keys.set(header.publicKey, createPublicKey({ key: der, format: "der", type: "spki" }));
        }
        assert.ok(verify(null, nativeHash, keys.get(header.publicKey), sig));
    }

    const permutation = loadGoElectionPermutation(readFileSync(goRand));
    const plans = new Map();
    assert.deepEqual(Cutoffs.map(({ Tick, Height }) => [Tick, Height]), [[2, 30], [3, 60]]);
    assert.equal(Headers[60].timestamp, 1610);
    for (const cutoff of Cutoffs) {
        const tick = BigInt(cutoff.Tick);
        const proof = boundary(Headers[cutoff.Height - 1]);
        const successor = boundary(Headers[cutoff.Height]);
        assert.equal(proof.stateRoot, cutoff.StateRoot);
        const rows = cutoff.Rows.map(({ Key, Value }) => ({
            key: Buffer.from(Key, "base64"), value: Buffer.from(Value, "base64"),
        }));
        assert.equal(rows.length, 93);
        const roster = replayElectionRosterFromState(clock, tick, proof, successor, rows, { maxLeaves: 93, maxBytes: 32768 });
        assert.deepEqual(roster.map((entry) => ({
            Name: entry.name, Address: entry.producingAddress, Weight: entry.weightBaseUnits.toString(),
        })), cutoff.Roster);
        const plan = replayElectionSchedule(proof.height, roster, permutation).map((entry) => entry.producingAddress);
        assert.equal(new Set(plan).size, 30);
        assert.deepEqual(plan, cutoff.Schedule);
        plans.set(tick, plan);
    }

    const produced = new Map([[2n, []], [3n, []]]);
    for (const header of Headers) {
        const { tick, slot } = electionSlotAt(clock.genesisTime, BigInt(header.timestamp));
        const plan = plans.get(tick);
        if (plan === undefined) {
            assert.equal(header.publicKey, BootstrapKey);
            continue;
        }
        const producer = Buffer.concat([Buffer.of(0), digest(Buffer.from(header.publicKey, "base64")).subarray(0, 19)]);
        assert.equal(producer.toString("hex"), plan[slot]);
        produced.get(tick).push(slot);
    }
    assert.deepEqual(produced.get(2n), Array.from({ length: 29 }, (_, index) => index + 1));
    assert.deepEqual(produced.get(3n), Array.from({ length: 30 }, (_, index) => index));
    t.diagnostic("R6_SIGNED_HISTORY 119 60 59 " + createHash("sha256").update(data).digest("hex"));
});
