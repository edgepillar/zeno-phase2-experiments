import assert from "node:assert/strict";
import test from "node:test";
import { assertPagedValidityBudgetTransitionAtActivation } from "./validity-batch-planning.mts";
import { inputKinds } from "./batch-budget.mts";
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
