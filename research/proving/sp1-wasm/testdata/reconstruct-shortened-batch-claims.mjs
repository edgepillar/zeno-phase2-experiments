import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readFileSync, readSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { sizeSubmitValidityBatch } from "../../submission-resources.mts";
import {
    auditPagedValidityBudgetTransitionAtCheckpoint, auditPagedValidityFallbackAtCheckpoint, preparePlannedValidityBatchWitness,
    selectValidityBatchPrefix, selectValidityBatchPrefixAtCheckpoint,
} from "../../validity-batch-planning.mts";
import { measureBatchWitnessAtCheckpoint, prepareBatchWitnessAtCheckpoint,
    prepareBatchWitnessPrefixWithinBytes, prepareBatchWitnessRange } from "../batch-witness-range.mts";

const [client, sdk, gasPath] = process.argv.slice(2);
assert(client && sdk && gasPath, "Supply the pinned client, SDK and executor gas table");
const from = (root, path) => import(pathToFileURL(resolve(root, path)).href);
const { ZenoReader, ZenoWriter } = await from(client, "src/codec.ts");
const { decodeBundle, decodeExecutionResult, OutboxKind } = await from(client, "src/decode.ts");
const { merkleRoot } = await from(client, "src/input.ts");
const { verifyProofByPath, verifyAbsenceByPath } = await from(sdk, "src/state/smt.ts");

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const sha3 = (...fields) => createHash("sha3-256").update(Buffer.concat(fields)).digest();
const zero = Buffer.alloc(32);
const zeroWhenEmpty = (bytes) => bytes.length === 0 ? zero : sha3(bytes);
const word = (bytes) => Math.ceil(bytes / 32);
const scalar = (value) => new ZenoWriter().u64(value).finish();
const value256 = (bytes) => BigInt("0x" + Buffer.from(bytes).toString("hex"));
const cost = (entry, length) => entry.base + entry.per_32_bytes * word(length);
const gasBytes = readFileSync(gasPath);
const gasDigest = sha256(gasBytes);
assert.equal(gasDigest, "1a1cab016d17033fddea289e0e56ba8d382a61f6bf8d65f6b939012b905cbe02");
const gas = JSON.parse(gasBytes);

const seedPins = [
    { bytes: 11_023, sha256: "3eedf2a83bb8ea992db6cafd4e6d5048cb52be5d8e6850e049a6c6bba78f5717" },
    { bytes: 732, sha256: "ab077fea67823ad0c942adaf0e1fabb9e408c4030775ffb65d82655aec43119d" },
    { bytes: 732, sha256: "286e488ee8887d047656f8bc23f6f81ac03dffff37745b77ecf961b244cbb285" },
];

function readExact(fd, size) {
    const buffer = Buffer.alloc(size + 1);
    let received = 0;
    while (received < buffer.length) {
        const count = readSync(fd, buffer, received, buffer.length - received, null);
        if (count === 0) break;
        received += count;
    }
    assert.equal(received, size, "Expected the complete retained witness and public values");
    return buffer.subarray(0, size);
}

function readSeedFile(path, pin) {
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
        const info = fstatSync(fd);
        assert(info.isFile() && info.size === pin.bytes, "Expected a regular file of the pinned seed size");
        return readExact(fd, pin.bytes);
    } finally {
        closeSync(fd);
    }
}

const mode = process.argv[5];
const fileSeedModes = ["--checkpoint-tail-draft", "--tail-draft", "--checkpoint-head-draft", "--checkpoint-bounded-head-draft"];
const namedSeeds = fileSeedModes.includes(mode) && process.argv[7] === "--seed-files";
let offset = 0;
const stream = namedSeeds ? undefined : readExact(0, seedPins.reduce((total, pin) => total + pin.bytes, 0));
const [source, main, resumed] = seedPins.map((pin, index) => {
    const bytes = namedSeeds ? readSeedFile(process.argv[8 + index], pin) : stream.subarray(offset, offset + pin.bytes);
    offset += pin.bytes;
    assert.equal(sha256(bytes), pin.sha256, "Seed bytes differ from their pinned digest");
    return bytes;
});

const moduleDigests = [
    "715e1ea078bc86d76df5fbc3ee86efc76c7233d4afb1e0878d766ca3c7a88766",
    "609847cf944be84b11847f4b364810dbee92d8c924ea406a5172b88269f6c3e4",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "961421c0b949403ee14909bd9b4fbf8696c18a6861a72fa56928725982776991",
];

function parts(witness) {
    const outer = new ZenoReader(witness);
    outer.fixed(31);
    const metadata = outer.fixed(132);
    const admission = new ZenoReader(outer.bytes());
    admission.fixed(Buffer.byteLength("zeno:admission-witness:v1\0"));
    const chain = admission.fixed(44);
    admission.fixed(88);
    const bundle = outer.bytes();
    return { metadata, admission, chain, bundle, outer };
}

function stateInputs(record, root) {
    const state = new Map();
    for (const row of record.witnesses) {
        const valid = row.value === null ? verifyAbsenceByPath(root, row.key, row.proof)
            : verifyProofByPath(root, row.key, row.value, row.proof);
        assert(valid, "DA witness does not authenticate the required state input");
        state.set(row.key.toString(), row.value === null ? null : Buffer.from(row.value));
    }
    return state;
}

function resultSections(raw, parsed) {
    const reader = new ZenoReader(raw);
    reader.fixed(74);
    assert.equal(reader.u32(), parsed.stateDiff.length);
    for (const row of parsed.stateDiff) reader.fixed(36 + (row.value?.length ?? 0));
    const tailOffset = raw.length - reader.remaining;
    assert.equal(reader.u32(), parsed.events.length);
    const events = parsed.events.map((event) => reader.fixed(52 + event.topics.length * 32 + event.data.length));
    assert.equal(reader.u32(), parsed.outbox.length);
    const outbox = parsed.outbox.map((message) =>
        reader.fixed((message.kind === OutboxKind.L1_WITHDRAWAL ? 133 : 81) + message.payload.length));
    assert(Buffer.from(reader.bytes()).equals(parsed.returnData));
    assert.equal(reader.u256(), parsed.claimedDeposit);
    reader.end();
    return { diff: raw.subarray(74, tailOffset), tail: raw.subarray(tailOffset), events, outbox };
}

function loadGas(code) {
    assert(code.subarray(0, 8).equals(Buffer.from("0061736d01000000", "hex")));
    let offset = 8;
    const counts = new Map();
    function varU32(end) {
        let value = 0;
        for (let digit = 0; digit < 5; digit++) {
            assert(offset < end, "Truncated fixture WebAssembly integer");
            const byte = code[offset++];
            value += (byte & 127) * 2 ** (7 * digit);
            if ((byte & 128) === 0) return value;
        }
        throw new Error("Oversized fixture WebAssembly integer");
    }
    while (offset < code.length) {
        const id = code[offset++];
        const size = varU32(code.length);
        const end = offset + size;
        assert(end <= code.length);
        assert.notEqual(id, 8, "The fixture may not have a start function");
        if ([3, 6, 11].includes(id)) counts.set(id, varU32(end));
        if (id === 4 || id === 9) assert.equal(varU32(end), 0, "Fixture table or element section is nonempty");
        offset = end;
    }
    const globals = counts.get(6) - 2;
    const functions = counts.get(3) - 6;
    assert(Number.isInteger(globals) && globals >= 0 && Number.isInteger(functions) && functions >= 0);
    const setup = gas.per_input_charges;
    return BigInt(setup.min_call + setup.runtime_witness_keys * gas.witness_key.cost +
        globals * setup.instantiate.per_global + functions * setup.instantiate.per_function +
        (counts.get(11) ?? 0) * setup.instantiate.per_data_segment + setup.code.per_32_bytes * word(code.length));
}

function runFixtureCall(code, frame, budget) {
    const load = loadGas(code);
    const module = new WebAssembly.Module(code);
    assert.equal(WebAssembly.Module.imports(module).length, 0);
    const { memory, run, __zenon_gas_set: setGas, __zenon_gas_get: getGas } = new WebAssembly.Instance(module).exports;
    const initialBytes = memory.buffer.byteLength;
    assert(initialBytes <= 64 * gas.memory_model.wasm_page_bytes && frame.length <= initialBytes);
    const initial = BigInt(initialBytes / gas.memory_model.wasm_page_bytes * gas.memory_model.memory_grow_per_page);
    assert(budget >= load + initial);
    const remaining = budget - load - initial;
    setGas(remaining);
    new Uint8Array(memory.buffer).set(frame);
    const result = run(0, frame.length);
    assert(result >= 0n && getGas() >= 0n && getGas() <= remaining);
    const pointer = Number(result >> 32n);
    const length = Number(result & 0xffff_ffffn);
    assert(length <= 65_536 && pointer + length <= memory.buffer.byteLength);
    return {
        blob: Buffer.from(new Uint8Array(memory.buffer, pointer, length)),
        gasUsed: budget - getGas(),
    };
}

function settleSuccessfulCall(row, blob, state, contract) {
    const effect = new ZenoReader(blob);
    assert.equal(effect.u16(), 1);
    assert.equal(effect.u64(), row.result.globalInputIndex);
    const diff = effect.list((reader) => {
        const path = sha3(contract, reader.bytes(32)).toString("hex");
        const length = reader.u32();
        const value = length === 0xffff_ffff ? null : Buffer.from(reader.fixed(length));
        return { path, value };
    });
    assert(blob.subarray(blob.length - effect.remaining).equals(row.sections.tail),
        "Instrumented call effects differ from the retained DA result");
    const effects = gas.post_execution_effect_charges;
    const expected = new Map();
    const leafSize = (value) => value === null ? 0 : 64 + value.length;
    let delta = 0n;
    let charges = gas.result_blob.per_32_bytes * word(blob.length) +
        cost(effects.return_data, row.result.returnData.length);
    for (const entry of diff) {
        assert(state.has(entry.path) && !expected.has(entry.path));
        expected.set(entry.path, entry.value);
        charges += cost(effects.state_diff_entry, entry.value?.length ?? 0) + gas.witness_key.cost;
        delta += BigInt(leafSize(entry.value) - leafSize(state.get(entry.path)));
    }
    if (delta !== 0n) {
        const path = sha3(contract, Buffer.of(0, 5)).toString("hex");
        const previous = state.get(path);
        assert(previous?.length === 16);
        const purchased = previous.readBigUInt64BE(0);
        const used = previous.readBigUInt64BE(8) + delta;
        assert(used >= 0n && used <= purchased);
        expected.set(path, Buffer.concat([scalar(purchased), scalar(used)]));
        charges += gas.witness_key.cost;
    }
    assert.equal(expected.size, row.result.stateDiff.length);
    for (const item of row.result.stateDiff) {
        const key = item.key.toString();
        assert(expected.has(key));
        const value = expected.get(key);
        assert(value === null ? item.value === null : item.value !== null && value.equals(item.value));
    }
    for (const event of row.result.events) charges += cost(effects.event, event.data.length);
    for (const message of row.result.outbox) charges += cost(effects.outbox_message, message.payload.length);
    return BigInt(charges);
}

const rows = [];
for (let ordinal = 0n; ordinal < 4n; ordinal++) {
    const one = prepareBatchWitnessRange(source, { start: ordinal, end: ordinal + 1n }, decodeBundle);
    const { admission, bundle, outer } = parts(one.witness);
    const header = Buffer.from(admission.fixed(164));
    const input = Buffer.from(admission.fixed(header.readUInt32BE(160)));
    admission.end();
    const code = Buffer.from(outer.bytes(1 << 20));
    assert.equal(sha256(code), moduleDigests[Number(ordinal)]);
    const records = decodeBundle(bundle);
    assert.equal(records.length, 1);
    const record = records[0];
    const result = decodeExecutionResult(record.executionResult);
    assert.equal(result.globalInputIndex, header.readBigUInt64BE(12));
    const deposit = value256(input.subarray(105, 137));
    const depositAsset = input.subarray(73, 105);
    const assetFlows = [];
    if (deposit !== 0n) assetFlows.push([depositAsset.toString("hex"), deposit, 0n]);
    for (const message of result.outbox) {
        if (message.kind === OutboxKind.L1_WITHDRAWAL) assetFlows.push([message.assetId.toString(), 0n, message.amount]);
    }
    const row = { input, result, sections: resultSections(record.executionResult, result),
        authorizedGas: input.readBigUInt64BE(65), fee: value256(header.subarray(128, 160)),
        deposit, depositAsset, assetFlows };
    const caller = header.subarray(20, 40);
    const contract = input.subarray(33, 65);
    const state = stateInputs(record, result.preStateRoot);
    const codePath = sha3(contract, Buffer.of(0, 1)).toString("hex");
    const preCodePath = sha3(contract, Buffer.of(0, 2)).toString("hex");
    assert(state.has(codePath) && state.has(preCodePath));
    const codeHash = state.get(codePath);
    if (code.length === 0) {
        assert.equal(input[0], 1);
        assert.equal(codeHash, null);
        assert.equal(state.get(preCodePath), null);
        assert(result.preStateRoot.getBytes().equals(result.postStateRoot.getBytes()));
        assert.equal(result.stateDiff.length + result.events.length + result.returnData.length, 0);
        const refund = new ZenoWriter().bytes32(zero).u64(result.globalInputIndex).u32(0).u8(1)
            .address(caller).bytes32(row.depositAsset).u256(row.deposit).bytes(Buffer.alloc(0)).finish();
        assert.equal(row.sections.outbox.length, 1);
        assert(Buffer.from(row.sections.outbox[0]).equals(refund));
        assert.equal(result.claimedDeposit, 0n);
        rows.push({ ...row, contract, codeHash: zero, gasUsed: 0n, status: 4 });
    } else {
        assert.equal(input[0], 0);
        assert.equal(row.deposit + result.claimedDeposit, 0n);
        assert(codeHash?.equals(sha3(code)));
        assert.equal(state.get(preCodePath)?.length, 32);
        assert.equal(input.readUInt32BE(137), input.length - 141);
        const frame = new ZenoWriter().u16(1)
            .bytes32(sha3(Buffer.from("ZENON_WASM_L2:admission-fixture")))
            .bytes32(sha3(Buffer.from("L1_CALLER:"), caller)).bytes32(contract).bytes32(codeHash)
            .raw(header.subarray(48, 96)).u64(result.globalInputIndex)
            .bytes32(row.depositAsset).u256(row.deposit).bytes(input.subarray(141)).finish();
        const execution = runFixtureCall(code, frame, row.authorizedGas);
        const gasUsed = execution.gasUsed + settleSuccessfulCall(row, execution.blob, state, contract);
        assert(gasUsed <= row.authorizedGas);
        rows.push({ ...row, contract, codeHash, gasUsed, status: 0 });
    }
}

function receipt(row, batchId) {
    return new ZenoWriter().u16(1).u64(row.result.globalInputIndex).bytes32(sha3(row.input)).u64(batchId)
        .bytes32(row.contract).bytes32(row.codeHash).u8(row.status).u64(row.gasUsed).i32(0)
        .bytes32(row.result.stateDiff.length === 0 ? zero : sha3(row.sections.diff))
        .bytes32(zeroWhenEmpty(row.result.returnData))
        .bytes32(merkleRoot(row.sections.events).getBytes()).u32(row.sections.events.length)
        .bytes32(merkleRoot(row.sections.outbox).getBytes()).u32(row.sections.outbox.length).finish();
}

function reconstructClaim(prepared) {
    const selected = rows.slice(Number(prepared.start), Number(prepared.end));
    const { metadata, chain } = parts(prepared.witness);
    const receipts = selected.map((row) => receipt(row, prepared.batchId));
    for (const raw of receipts) assert.equal(raw.length, 263);
    const flows = new Map();
    const add = (asset, credit, debit) => {
        const [previousCredit, previousDebit] = flows.get(asset) ?? [0n, 0n];
        flows.set(asset, [previousCredit + credit, previousDebit + debit]);
    };
    for (const row of selected) {
        for (const [asset, credit, debit] of row.assetFlows) add(asset, credit, debit);
    }
    assert(flows.size <= 16);
    const publicFlows = [...flows].filter(([, [credit, debit]]) => credit !== 0n || debit !== 0n)
        .sort(([a], [b]) => a.localeCompare(b));
    const writer = new ZenoWriter().raw(Buffer.from("zeno:settlement-claim:v1\0")).raw(chain)
        .u16(prepared.version).u16(1).u16(1).u64(prepared.batchId).raw(metadata.subarray(40))
        .u64(prepared.start).u64(prepared.end)
        .u64(selected[0].result.globalInputIndex).u64(selected.at(-1).result.globalInputIndex)
        .bytes32(prepared.startPrefixHash).bytes32(prepared.endPrefixHash)
        .bytes32(prepared.preStateRoot).bytes32(prepared.postStateRoot)
        .bytes32(merkleRoot(selected.map((row) => row.input)).getBytes())
        .bytes32(merkleRoot(receipts).getBytes())
        .bytes32(merkleRoot(selected.flatMap((row) => row.sections.events)).getBytes())
        .bytes32(merkleRoot(selected.flatMap((row) => row.sections.outbox)).getBytes())
        .bytes32(prepared.daHash).u8(0).u256(selected.reduce((sum, row) => sum + row.fee, 0n))
        .u64(selected.reduce((sum, row) => sum + row.authorizedGas, 0n)).u32(publicFlows.length);
    for (const [asset, [credit, debit]] of publicFlows) {
        writer.bytes32(Buffer.from(asset, "hex")).u256(credit).u256(debit);
    }
    return { prepared, publicValues: Buffer.from(writer.finish()) };
}

function claim(range) {
    return reconstructClaim(prepareBatchWitnessRange(source, range, decodeBundle));
}

/** Reconstruct the pinned fixture claim and its receipts using the checkpoint's selected batch ID. */
export function reconstructShortenedFixtureBatchAtCheckpoint(checkpoint, maxWitnessBytes) {
    return reconstructClaim(prepareBatchWitnessAtCheckpoint(source, checkpoint, decodeBundle, 2, maxWitnessBytes));
}

export function reconstructCheckpointHeadDraft(maxWitnessBytes) {
    const range = { start: 0n, end: 3n, batchId: 0n, version: 2 };
    if (maxWitnessBytes === undefined) return claim(range);
    return reconstructClaim(prepareBatchWitnessPrefixWithinBytes(source, range, maxWitnessBytes, decodeBundle));
}

export function reconstructPlannedShortenedFixtureBatch(plan, selection) {
    return reconstructClaim(preparePlannedValidityBatchWitness(plan, selection, { source, decodeDaBundle: decodeBundle }));
}

const original = [
    { expected: main, ...claim({ start: 0n, end: 4n }) },
    { expected: resumed, ...claim({ start: 1n, end: 4n }) },
];
for (const row of original) assert(row.publicValues.equals(row.expected),
    `Claim differs over [${row.prepared.start},${row.prepared.end})`);

const planningPolicy = {
    maxBatchGas: 50_000_000n, maxAuthorizedInputGas: 10_000_000n, batchOverheadGas: 1_000n,
    structuralGas: {
        CallL2: 750n, Deposit: 500n, DeployStart: 100n, DeployChunk: 200n,
        DeployFinalize: 1_500n, Upgrade: 1_800n, TransferOwnership: 100n, BuyStorage: 200n,
    },
};
const planningBudget = {
    snapshot: {
        availablePlasma: 134_400n, sporkEnforced: true,
        frontier: { version: 3, nextFusionPrice: 1_179n, nextWorkPrice: 1_061n },
    },
    workPlasmaBudget: 94_500n, remainingMomentumBasePlasma: 140_952n, methodPlasma: null,
};
const replayedInputs = rows.map((row, ordinal) => ({
    ordinal: BigInt(ordinal), kind: row.input[0] === 0 ? "CallL2" : "Deposit",
    authorizedGas: row.authorizedGas,
    assetUses: row.assetFlows.map(([assetId, credit, debit]) => ({
        assetId, hasNonzeroFlow: credit !== 0n || debit !== 0n,
    })),
}));

/** Return the replayed fixture inputs covered by a window opened by SettlementStorage. */
export function replayShortenedFixtureWindowAtCheckpoint(planning) {
    const { checkpoint, genesisHash, domainId, preStateRoot, start, replayEnd, nextBatchId } = planning;
    if (replayEnd.ordinal !== start.ordinal) {
        measureBatchWitnessAtCheckpoint(source, {
            chainIdentifier: BigInt(checkpoint.chainIdentifier), genesisHash: genesisHash.getBytes(),
            domainId, preStateRoot, prefix: { nextBatchId, start, end: replayEnd },
        }, decodeBundle);
    }
    return replayedInputs.slice(Number(start.ordinal), Number(replayEnd.ordinal));
}

/** Plan this fixture using a replay window opened by SettlementStorage. */
export function planShortenedFixtureAtCheckpoint(planning, pricing, maxWitnessBytes) {
    const { snapshot: { availablePlasma }, ...limits } = planningBudget;
    const inputs = maxWitnessBytes === undefined ? replayShortenedFixtureWindowAtCheckpoint(planning)
        : replayedInputs.slice(Number(planning.start.ordinal), Number(planning.replayEnd.ordinal));
    return selectValidityBatchPrefixAtCheckpoint(
        planning, planningPolicy, { ...limits, availablePlasma, pricing },
        inputs,
        maxWitnessBytes === undefined ? undefined : { source, decodeDaBundle: decodeBundle, maxBytes: maxWitnessBytes },
    );
}

/** Audit the retained shortened witnesses from the accepted cursor to the proved tip. */
export function auditShortenedFixtureBudgetTransitionAtCheckpoint(
    planning, maxBytes, maxAuthorizedInputGas = planningPolicy.maxAuthorizedInputGas, funding,
) {
    const pages = shortenedFixtureBatches
        .filter(({ prepared }) => prepared.start >= planning.start.ordinal && prepared.end <= planning.admittedTip.ordinal)
        .map(({ prepared }) => ({
            inputs: replayedInputs.slice(Number(prepared.start), Number(prepared.end)),
            source: prepared.witness,
            endHash: { getBytes: () => prepared.endPrefixHash },
        }));
    const proposed = { ...planningPolicy, maxBatchGas: planning.maxBatchGas, maxAuthorizedInputGas };
    const witness = { decodeDaBundle: decodeBundle, maxBytes };
    return funding === undefined
        ? auditPagedValidityBudgetTransitionAtCheckpoint(planning, proposed, witness, pages)
        : auditPagedValidityFallbackAtCheckpoint(planning, proposed, { ...witness, decodeExecutionResult }, funding, pages);
}

const admittedEnd = BigInt(replayedInputs.length);
const headPlan = selectValidityBatchPrefix(planningPolicy, planningBudget, 0n, admittedEnd, replayedInputs);
assert.equal(headPlan.end, 3n);
assert.equal(headPlan.stopReason, "submission-plasma-limit");
const tailPlan = selectValidityBatchPrefix(
    planningPolicy, planningBudget, headPlan.end, admittedEnd, replayedInputs.slice(headPlan.accepted),
);
assert.equal(tailPlan.end, admittedEnd);
assert.equal(tailPlan.stopReason, "admitted-tip");

const head = claim({ start: headPlan.start, end: headPlan.end, version: 2 });
const tail = claim({ start: tailPlan.start, end: tailPlan.end, version: 2, batchId: head.prepared.batchId + 1n });
for (const [plan, { publicValues }] of [[headPlan, head], [tailPlan, tail]]) {
    assert.equal(plan.submission?.claimBytes, publicValues.length);
    assert.equal(plan.submission.assetFlowCount, publicValues.readUInt32BE(536));
    assert.equal(plan.submission.dataPlasma, 140_952n);
    assert.equal(plan.submission.resourceQuote.status, "quoted");
    assert.equal(plan.submission.resourceQuote.workPlasma, 28_603n);
    assert.equal(plan.submission.resourceQuote.requiredDifficulty, 42_904_500n);
}
assert.equal(sha256(head.prepared.witness), "df2c679fa3fe61319b817215f921045a29159673232177da1d8086950073835d");
assert.equal(sha256(tail.prepared.witness), "6e2a814cec144a018dc3a1e5d9f4c9c4f0e794c5f46c70a5e101ecda59b0f9ff");
assert.equal(head.publicValues.length, 636);
assert.equal(tail.publicValues.length, 636);
assert.equal(sha256(head.publicValues), "a4ee7d8b2df22a0eb56c9d6829e8c3b6ae8fe9df20c264df2164ead511f5cdc9");
assert.equal(sha256(tail.publicValues), "5a14bbcb0da6da81de5fbfe7cecd2370ba0bb5d8c844259ea0d712e6591c8e2d");
assert(head.prepared.endPrefixHash.equals(tail.prepared.startPrefixHash));
assert(head.prepared.postStateRoot.equals(tail.prepared.preStateRoot));

function summarize({ prepared, publicValues }) {
    const masked = createHash("sha256").update(publicValues).digest();
    masked[0] &= 0x1f;
    const flowCount = publicValues.readUInt32BE(536);
    const submission = sizeSubmitValidityBatch(flowCount);
    assert.equal(publicValues.length, submission.claimBytes);
    return {
        start: prepared.start, end: prepared.end, version: prepared.version, batch_id: prepared.batchId,
        claim_bytes: publicValues.length, claim_sha256: sha256(publicValues), masked_claim_sha256: masked.toString("hex"),
        input_root: publicValues.toString("hex", 335, 367), receipt_root: publicValues.toString("hex", 367, 399),
        event_root: publicValues.toString("hex", 399, 431), outbox_root: publicValues.toString("hex", 431, 463),
        da_hash: publicValues.toString("hex", 463, 495), total_fees: value256(publicValues.subarray(496, 528)),
        authorized_gas: publicValues.readBigUInt64BE(528), asset_flow_count: flowCount,
        candidate_abi_bytes: submission.dataBytes, candidate_data_plasma: submission.dataPlasma,
        witness_sha256: sha256(prepared.witness),
    };
}

export const shortenedFixtureBatches = [head, tail];

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
    const report = {
        scope: "PINNED_SYNTHETIC_CALL_AND_DEPOSIT_FIXTURE",
        gas_table_sha256: gasDigest, original_claims: original.map(summarize), expected_v2_claims: [head, tail].map(summarize),
        submission_planning: {
            scope: "SYNTHETIC_GAS_AND_PLASMA_BUDGETS",
            policy: planningPolicy, budget: planningBudget, head: headPlan, tail: tailPlan,
        },
        input_receipts: rows.map((row) => ({
            global_input_index: row.result.globalInputIndex, status: row.status, gas_used: row.gasUsed,
        })),
        new_sp1_execution: "NOT_RUN", proof_verification: "NOT_RUN",
    };
    console.log(JSON.stringify(report, (_, value) => typeof value === "bigint" ? value.toString() : value));
}
