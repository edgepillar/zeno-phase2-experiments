import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { checkClaimedBatchGas, inputKinds, selectBatchBudgetPrefix } from "../../batch-budget.mts";
import { prepareBatchWitnessPrefixWithinBytes, prepareBatchWitnessRange } from "../batch-witness-range.mts";

const [client, artifact, byteLimit] = process.argv.slice(2);
assert(client && artifact, "Supply the pinned Zeno client checkout and the manifest or a batch name");
assert(byteLimit === undefined || /^[1-9][0-9]*$/.test(byteLimit), "Invalid witness byte limit");
const maxWitnessBytes = byteLimit === undefined ? undefined : Number(byteLimit);
const { decodeBundle } = await import(pathToFileURL(resolve(client, "src/decode.ts")));
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const pin = (bytes) => ({ bytes: bytes.length, sha256: sha256(bytes) });

const witnessBytes = 67_846;
const claimBytes = 540;
const input = Buffer.alloc(witnessBytes + claimBytes + 1);
let received = 0;
while (received < input.length) {
    const count = readSync(0, input, received, input.length - received, null);
    if (count === 0) break;
    received += count;
}
assert.equal(received, witnessBytes + claimBytes, "Expected the qualified full witness followed by its public values");
const witness = input.subarray(0, witnessBytes);
const claim = input.subarray(witnessBytes, received);
assert.equal(sha256(witness), "a1f512e361f085d442afc36969008e7f377118779a31f9b9a4f1193be4ce212d");
assert.equal(sha256(claim), "971858f589f1f91c74b26a6dad489c732a477d19952886286e6c44ee0422b918");
const start = claim.readBigUInt64BE(175);
const end = claim.readBigUInt64BE(183);
let inputs;
const whole = prepareBatchWitnessRange(witness, { start, end }, (bundle) => {
    const records = decodeBundle(bundle);
    inputs = records.map(({ inputData }, index) => ({
        ordinal: start + BigInt(index),
        kind: inputKinds[inputData[0]],
        authorizedGas: inputData[0] <= 1 ? Buffer.from(inputData).readBigUInt64BE(65) : 0n,
    }));
    return records;
});
assert.deepEqual(whole.witness, witness);
assert.equal(whole.version, claim.readUInt16BE(69));
assert.equal(whole.batchId, claim.readBigUInt64BE(75));
assert.equal(whole.firstInputSeq, claim.readBigUInt64BE(191));
assert.equal(whole.lastInputSeq, claim.readBigUInt64BE(199));
assert(whole.startPrefixHash.equals(claim.subarray(207, 239)) && whole.endPrefixHash.equals(claim.subarray(239, 271)));
assert(whole.preStateRoot.equals(claim.subarray(271, 303)) && whole.postStateRoot.equals(claim.subarray(303, 335)));
assert(whole.daHash.equals(claim.subarray(463, 495)));
assert.equal(whole.totalBatchFees, BigInt(`0x${claim.toString("hex", 496, 528)}`));
assert.equal(whole.totalBatchGas, claim.readBigUInt64BE(528));
const firstFive = prepareBatchWitnessRange(witness, { start, end: 5n }, decodeBundle);
const atBoundary = prepareBatchWitnessPrefixWithinBytes(
    witness, { start, end }, firstFive.witness.length, decodeBundle,
);
const belowBoundary = prepareBatchWitnessPrefixWithinBytes(
    witness, { start, end }, firstFive.witness.length - 1, decodeBundle,
);
assert.equal(atBoundary.end, 5n);
assert.equal(belowBoundary.end, 4n);

const policy = {
    maxBatchGas: 50_000_000n,
    maxAuthorizedInputGas: 10_000_000n,
    batchOverheadGas: 1_000n,
    maxCompilerInputs: 1,
    structuralGas: {
        CallL2: 750n, Deposit: 500n, DeployStart: 100n, DeployChunk: 200n,
        DeployFinalize: 1_500n, Upgrade: 1_800n, TransferOwnership: 100n, BuyStorage: 200n,
    },
};
const outputs = new Map();
const ranges = [];
let previousRoot = whole.preStateRoot;
let previousPrefix = whole.startPrefixHash;
let fees = 0n;
let gas = 0n;
for (let cursor = start; cursor < end;) {
    const available = inputs.slice(Number(cursor - start));
    const candidate = selectBatchBudgetPrefix(policy, cursor, end, available);
    assert(candidate.end > cursor, "The fixture policy must allow the first input");
    const batchId = whole.batchId + BigInt(ranges.length);
    const range = { start: cursor, end: candidate.end, batchId };
    const prepared = maxWitnessBytes === undefined
        ? prepareBatchWitnessRange(witness, range, decodeBundle)
        : prepareBatchWitnessPrefixWithinBytes(witness, range, maxWitnessBytes, decodeBundle);
    const selected = available.slice(0, Number(prepared.end - cursor));
    const plan = prepared.end === candidate.end ? candidate : selectBatchBudgetPrefix(policy, cursor, prepared.end, selected);
    checkClaimedBatchGas(policy, cursor, prepared.end, selected, plan.totalBatchGas);
    const selectedCompilerInputs = selected.filter(({ kind }) => kind === "DeployFinalize" || kind === "Upgrade");
    assert(selectedCompilerInputs.length <= policy.maxCompilerInputs);
    assert(prepared.preStateRoot.equals(previousRoot));
    assert(prepared.startPrefixHash.equals(previousPrefix));
    assert.equal(prepared.totalBatchGas, plan.authorizedGas);
    previousRoot = prepared.postStateRoot;
    previousPrefix = prepared.endPrefixHash;
    fees += prepared.totalBatchFees;
    gas += prepared.totalBatchGas;

    const name = `${maxWitnessBytes === undefined ? "compiler" : "bounded"}-${batchId}.witness`;
    outputs.set(name, prepared.witness);
    ranges.push({
        start: cursor, end: plan.end, batchId,
        compilerInputOrdinals: selectedCompilerInputs.map(({ ordinal }) => ordinal),
        authorizedGas: plan.authorizedGas, proposedGas: plan.totalBatchGas,
        stopReason: prepared.end === candidate.end ? candidate.stopReason : "witness-byte-limit",
        witness: { name, ...pin(prepared.witness) }, daHash: prepared.daHash.toString("hex"),
        startPrefixHash: prepared.startPrefixHash.toString("hex"), endPrefixHash: prepared.endPrefixHash.toString("hex"),
        preStateRoot: prepared.preStateRoot.toString("hex"), postStateRoot: prepared.postStateRoot.toString("hex"),
    });
    cursor = plan.end;
}
assert(previousRoot.equals(whole.postStateRoot) && previousPrefix.equals(whole.endPrefixHash));
assert.equal(fees, whole.totalBatchFees);
assert.equal(gas, whole.totalBatchGas);

if (artifact === "manifest") {
    const manifest = {
        scope: "SYNTHETIC_DEPLOYMENT_PARTITION",
        guestElfSha256: "1df75c502358f04309fa002df6890b87233d2aa3266e8582fe6190fa32307ba5",
        source: { witness: pin(witness), public: pin(claim) },
        policy, ...(maxWitnessBytes === undefined ? {} : { maxWitnessBytes }), ranges,
        firstFiveBoundary: { bytes: firstFive.witness.length, at: atBoundary.end, below: belowBoundary.end },
    };
    process.stdout.write(JSON.stringify(manifest, (_, value) => typeof value === "bigint" ? value.toString() : value) + "\n");
} else {
    assert(outputs.has(artifact), "Unknown partition artifact");
    process.stdout.write(outputs.get(artifact));
}
