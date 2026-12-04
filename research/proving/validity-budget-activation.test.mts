import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { assertPagedValidityBudgetTransitionAtActivation, auditValidityBudgetTransitionAtCheckpoint } from "./validity-batch-planning.mts";
import { maxWitnessBytes, prepareBatchWitnessPrefixWithinBytes } from "./sp1-wasm/batch-witness-range.mts";
import { inputKinds, maxBatchInputs, selectBatchBudgetPrefix } from "./batch-budget.mts";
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

function encodeU64(value: bigint): Buffer {
    const field = Buffer.alloc(8);
    field.writeBigUInt64BE(value);
    return field;
}

function lengthPrefixed(bytes: Buffer): Buffer {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    return Buffer.concat([length, bytes]);
}

function decodeActivationDa(bytes: Uint8Array) {
    const source = Buffer.from(bytes);
    const records = [];
    let offset = 0;
    while (offset < source.length) {
        const globalInputIndex = source.readBigUInt64BE(offset);
        const inputEnd = offset + 12 + source.readUInt32BE(offset + 8);
        const inputData = source.subarray(offset + 12, inputEnd);
        assert.equal(source.readUInt32BE(inputEnd), 0);
        const end = inputEnd + 8 + source.readUInt32BE(inputEnd + 4);
        records.push({
            globalInputIndex, inputData, executionResult: source.subarray(inputEnd + 8, end),
            witnesses: [], deployChunkData: null,
        });
        offset = end;
    }
    assert.equal(offset, source.length);
    return records;
}

function activationFixture() {
    const count = maxBatchInputs + 1;
    const context = Buffer.alloc(44);
    context.writeBigUInt64BE(BigInt(window.checkpoint.chainIdentifier));
    context.set(window.genesisHash.getBytes(), 8);
    context.writeUInt32BE(window.domainId, 40);
    const sha3 = (...values: Buffer[]) => createHash("sha3-256").update(Buffer.concat(values)).digest();
    const roots = Array.from({ length: count + 1 }, (_, index) => Buffer.alloc(32, index + 1));
    const prefix = [sha3(Buffer.from("zeno:input-prefix:genesis:v1\0"), context)];
    const admitted: Buffer[] = [];
    const da: Buffer[] = [];
    const transitions: Buffer[] = [];
    const inputs = Array.from({ length: count }, (_, ordinal) => ({
        ordinal: BigInt(ordinal), kind: "CallL2" as const, authorizedGas: BigInt(10 + ordinal),
    }));
    const globalIndex = (ordinal: number) => BigInt(20 + 2 * ordinal);
    for (const [index, input] of inputs.entries()) {
        const data = Buffer.alloc(141);
        data[1] = index + 1;
        data.writeBigUInt64BE(input.authorizedGas, 65);
        const header = Buffer.alloc(164);
        header.writeUInt32BE(window.domainId);
        header.writeBigUInt64BE(input.ordinal, 4);
        header.writeBigUInt64BE(globalIndex(index), 12);
        header.writeBigUInt64BE(8n, 48);
        header.set(Buffer.alloc(32, 0x53), 64);
        header.writeUInt32BE(data.length, 160);
        const record = Buffer.concat([header, data]);
        admitted.push(record);
        prefix.push(sha3(Buffer.from("zeno:input-prefix:link:v1\0"), prefix[index], record));
        const result = Buffer.alloc(index === count - 1 ? 138 : 122);
        result.writeUInt16BE(1);
        result.writeBigUInt64BE(globalIndex(index), 2);
        result.set(roots[index], 10);
        result.set(roots[index + 1], 42);
        da.push(Buffer.concat([encodeU64(globalIndex(index)), lengthPrefixed(data), Buffer.alloc(4), lengthPrefixed(result)]));
        transitions.push(Buffer.concat([Buffer.alloc(4), roots[index], Buffer.alloc(7)]));
    }
    const boundary = (index: number) => ({
        ordinal: BigInt(index), hash: { getBytes: () => prefix[index] },
        lastGlobalIndex: index === 0 ? 0n : globalIndex(index - 1),
    });
    const anchor = {
        ...window, preStateRoot: roots[0], start: boundary(0), admittedEnd: BigInt(count),
        replayEnd: boundary(maxBatchInputs), admittedTip: boundary(count),
    };
    const pages = [[0, maxBatchInputs], [maxBatchInputs, count]].map(([start, end]) => {
        const admissionData = Buffer.concat([
            Buffer.from("zeno:admission-witness:v1\0"), context, encodeU64(BigInt(start)), prefix[start],
            encodeU64(boundary(start).lastGlobalIndex), encodeU64(BigInt(end)), prefix[end], ...admitted.slice(start, end),
        ]);
        return {
            anchor, inputs: inputs.slice(start, end), endHash: boundary(end).hash,
            source: Buffer.concat([
                Buffer.from("zeno:admitted-batch-witness:v2\0"), encodeU64(window.nextBatchId), roots[start], Buffer.alloc(92),
                lengthPrefixed(admissionData), lengthPrefixed(Buffer.concat(da.slice(start, end))),
                ...transitions.slice(start, end),
            ]),
        };
    });
    return { anchor, pages, count };
}

test("activates exact limits and drains both pages of a 65-input queue", (t) => {
    const { anchor, pages, count } = activationFixture();
    const policy = { ...candidate, maxAuthorizedInputGas: 74n, maxBatchGas: 77n, batchOverheadGas: 2n };
    const maxBytes = pages[1].source.byteLength;
    const activation = assertPagedValidityBudgetTransitionAtActivation(
        () => anchor, policy, { maxBytes, decodeDaBundle: decodeActivationDa }, pages,
    );
    assert.equal(activation.audit.gas.checked, 65n);
    assert.equal(activation.audit.fits, true);
    assert.equal(activation.maxWitnessBytes, maxBytes);
    assert.deepEqual(activation.audit.witness?.limitingInput, { ordinal: 64n, requiredBytes: maxBytes });
    assert.deepEqual(activation.audit.witness?.pages, pages.map(({ inputs, source }, index) => ({
        start: inputs[0].ordinal, end: index === 0 ? 64n : 65n,
        sourceSha256: createHash("sha256").update(source).digest("hex"),
    })));

    let cursor = 0n;
    let batches = 0;
    for (const page of pages) {
        const pageStart = page.inputs[0].ordinal;
        const pageEnd = pageStart + BigInt(page.inputs.length);
        while (cursor < pageEnd) {
            const remaining = page.inputs.slice(Number(cursor - pageStart));
            const gas = selectBatchBudgetPrefix(activation.policy, cursor, pageEnd, remaining);
            assert(gas.end > cursor);
            const witness = prepareBatchWitnessPrefixWithinBytes(
                page.source, { start: cursor, end: gas.end, version: 2 },
                activation.maxWitnessBytes, decodeActivationDa,
            );
            assert.equal(witness.start, cursor);
            assert(witness.end > cursor && witness.end <= gas.end);
            assert(witness.witness.byteLength <= activation.maxWitnessBytes);
            cursor = witness.end;
            batches++;
        }
    }
    assert.equal(cursor, BigInt(count));
    assert.equal(batches, count);
    t.diagnostic(`Activated 65 inputs over witness pages of 64 and 1 at a ${maxBytes}-byte limit. Drained 65 contiguous batches.`);
});
