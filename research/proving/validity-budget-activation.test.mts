import assert from "node:assert/strict";
import test from "node:test";
import { assertPagedValidityBudgetTransitionAtActivation, auditValidityBudgetTransitionAtCheckpoint } from "./validity-batch-planning.mts";
import { maxWitnessBytes } from "./sp1-wasm/batch-witness-range.mts";
import { inputKinds, maxBatchInputs } from "./batch-budget.mts";
import type { BatchBudgetPolicy } from "./batch-budget.mts";

const endpoint = {
    ordinal: 0n, lastGlobalIndex: 0n, hash: { getBytes: () => Buffer.alloc(32, 1) },
};
const window = {
    checkpoint: { chainIdentifier: 1, height: 10, hash: "02".repeat(32) },
    genesisHash: { getBytes: () => Buffer.alloc(32, 3) },
    domainId: 2, maxBatchGas: 200n, nextBatchId: 1n, preStateRoot: Buffer.alloc(32, 4),
    start: endpoint, replayEnd: endpoint, admittedEnd: 0n, admittedTip: endpoint,
};
const candidate: BatchBudgetPolicy = {
    maxBatchGas: 100n, maxAuthorizedInputGas: 90n, batchOverheadGas: 1n,
    structuralGas: Object.fromEntries(inputKinds.map(kind => [kind, 1n])) as BatchBudgetPolicy["structuralGas"],
};
const budget = { maxBytes: 1024, decodeDaBundle: () => [] };

test("retains the same authenticated state through the budget activation check", () => {
    let reads = 0;
    const result = assertPagedValidityBudgetTransitionAtActivation(() => {
        reads++;
        return window;
    }, candidate, budget, []);
    assert.equal(reads, 2);
    assert.equal(result.audit.gas.checked, 0n);
    assert.deepEqual(result.policy, candidate);
    assert.notEqual(result.policy.structuralGas, candidate.structuralGas);
});

test("requires reauditing at a later checkpoint even when the queue is still empty", () => {
    const later = { ...window, checkpoint: { ...window.checkpoint, height: 11, hash: "05".repeat(32) } };
    const views = [window, later].values();
    assert.throws(
        () => assertPagedValidityBudgetTransitionAtActivation(() => views.next().value!, candidate, budget, []),
        /requires a new audit/,
    );
});

test("rejects activation pages from a different checkpoint, domain or pending range before replay", () => {
    const anchors = [
        { ...window, checkpoint: { ...window.checkpoint, hash: "05".repeat(32) } },
        { ...window, domainId: window.domainId + 1 },
        { ...window, start: { ...endpoint, hash: { getBytes: () => Buffer.alloc(32, 6) } } },
        { ...window, admittedTip: { ...endpoint, lastGlobalIndex: 1n } },
    ];
    for (const anchor of anchors) {
        const page = {
            anchor,
            get inputs() { return assert.fail("Replay must wait for the activation anchor"); },
            get source() { return assert.fail("Replay must wait for the activation anchor"); },
            get endHash() { return assert.fail("Replay must wait for the activation anchor"); },
        };
        assert.throws(
            () => assertPagedValidityBudgetTransitionAtActivation(() => window, candidate, budget, [page]),
            /different activation checkpoint or queue/,
        );
    }
});

test("checks witness byte bounds during activation of an empty queue", () => {
    for (const maxBytes of [0, 1.5, maxWitnessBytes + 1]) {
        assert.throws(
            () => assertPagedValidityBudgetTransitionAtActivation(() => window, candidate, { ...budget, maxBytes }, []),
            /Invalid batch witness byte limit/,
        );
    }
    for (const maxBytes of [1, maxWitnessBytes]) {
        const result = assertPagedValidityBudgetTransitionAtActivation(() => window, candidate, { ...budget, maxBytes }, []);
        assert.equal(result.audit.fits, true);
        assert.equal(result.audit.witness, null);
    }
});

test("checks the supplied witness byte limit in a bounded audit of an empty queue", () => {
    const witness = { ...budget, source: Buffer.alloc(0) };
    assert.throws(
        () => auditValidityBudgetTransitionAtCheckpoint(window, candidate, [], { ...witness, maxBytes: 0 }),
        /Invalid batch witness byte limit/,
    );
    assert.equal(auditValidityBudgetTransitionAtCheckpoint(window, candidate, [], witness).fits, true);
    assert.equal(auditValidityBudgetTransitionAtCheckpoint(window, candidate, []).witness, null);
});

test("requires a new activation audit when the admitted tip advances at the same checkpoint", () => {
    const tip = { ordinal: 1n, lastGlobalIndex: 1n, hash: { getBytes: () => Buffer.alloc(32, 7) } };
    const newer = { ...window, admittedEnd: tip.ordinal, admittedTip: tip, replayEnd: tip };
    const views = [window, newer].values();
    assert.throws(
        () => assertPagedValidityBudgetTransitionAtActivation(() => views.next().value!, candidate, budget, []),
        /requires a new audit/,
    );
});

test("returns the witness limit captured with the gas policy", () => {
    const liveBudget = { ...budget };
    let reads = 0;
    const activation = assertPagedValidityBudgetTransitionAtActivation(() => {
        if (++reads === 2) liveBudget.maxBytes = 2048;
        return window;
    }, candidate, liveBudget, []);

    assert.equal(activation.maxWitnessBytes, budget.maxBytes);
    assert.equal(activation.audit.witness, null);
    assert.equal(liveBudget.maxBytes, 2048);
    assert.deepEqual(activation.policy, candidate);
});

test("checks page size before reading the replay witness", () => {
    for (const count of [0, maxBatchInputs + 1]) {
        const page = {
            anchor: window,
            inputs: Array.from({ length: count }, (_, ordinal) => ({
                ordinal: BigInt(ordinal), kind: "CallL2" as const, authorizedGas: 1n,
            })),
            get source() { return assert.fail("The page size must be checked before reading the witness"); },
            get endHash() { return assert.fail("The page size must be checked before reading the end hash"); },
        };
        assert.throws(
            () => assertPagedValidityBudgetTransitionAtActivation(() => window, candidate, budget, [page]),
            /Unexpected pending page size/,
        );
    }
});
