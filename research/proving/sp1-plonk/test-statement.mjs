import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import test from "node:test";

import {
    assertPreparedValidityClaimAtCheckpoint, quotePreparedValiditySubmissionAtCheckpoint, sp1V61VerifierInputs,
} from "./statement.mts";
import { assertNativeVerifierReceipt, encodeNativeRegisteredProof, verifyNativeRegisteredProof } from "./native-registered-verifier.mts";

const modulus = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const encode = (value) => value.toString(16).padStart(64, "0");
const emptyWrapper = { registryId: "00".repeat(32), registryPayload: new Uint8Array() };
const inputs = (program) => sp1V61VerifierInputs(program, emptyWrapper, new Uint8Array(), new Uint8Array());
const runtimeExecutable = realpathSync(process.execPath);
const verifierFixture = (() => {
    const bytes = readFileSync(runtimeExecutable);
    return { path: runtimeExecutable, bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") };
})();

test("the largest canonical BN254 program word reaches wrapper selection", () => {
    assert.throws(() => inputs(encode(modulus - 1n)), /Unsupported SP1 v6.1.0 registry profile/);
});

test("matches the v6.1.0 SHA-256 public input words for the published fixture", {
    skip: !process.env.SP1_PLONK_FIXTURE || !process.env.SP1_PLONK_KEY,
}, () => {
    const fixtureBytes = readFileSync(process.env.SP1_PLONK_FIXTURE);
    const key = readFileSync(process.env.SP1_PLONK_KEY);
    assert.equal(fixtureBytes.length, 2128);
    assert.equal(createHash("sha256").update(fixtureBytes).digest("hex"),
        "e27f39ff21309ab408ab7a094c40d0ec0d286baa60c279d16302d1c9e1cb3d16");
    assert.equal(key.length, 34_368);
    assert.equal(createHash("sha256").update(key).digest("hex"),
        "5a093a2fcb46394f5cadfe55c44d4d572fad9cec7aeb38026b0278322ef07fac");

    const fixture = JSON.parse(fixtureBytes.toString("utf8"));
    const root = Buffer.from("002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352", "hex");
    const registryPayload = Buffer.concat([Buffer.of(1), root, key]);
    const registryId = createHash("sha3-256").update("zeno:validity-verifier:v1\0").update(registryPayload).digest("hex");
    const words = sp1V61VerifierInputs(fixture.programVKey.slice(2), { registryId, registryPayload },
        Buffer.from(fixture.publicValues.slice(2), "hex"), Buffer.from(fixture.proofBytes.slice(2), "hex"));

    assert.equal(words.length, 5);
    assert.ok(words.every((word) => word.length === 32));
    assert.equal(createHash("sha256").update(Buffer.concat(words)).digest("hex"),
        "336306f515950be167a7fd68834dc76057d783b5e629de7991e628a500ed172d");
});

test("program words at the field modulus and zero are rejected", () => {
    assert.throws(() => inputs(encode(modulus)), /outside the BN254 scalar field/);
    assert.throws(() => inputs(encode(0n)), /verification key is zero/);
});

test("native verifier requests preserve all four inputs and fit the Go request limit", () => {
    const proof = {
        registryPayload: Buffer.alloc(34_401, 1),
        programVKey: Buffer.alloc(32, 2),
        publicValues: Buffer.alloc(2_076, 3),
        wrappedProof: Buffer.alloc(964, 4),
    };
    const wire = encodeNativeRegisteredProof(proof);
    assert.ok(Buffer.byteLength(wire) < 51 * 1024);
    const fields = JSON.parse(wire);
    for (const [key, value] of Object.entries(proof)) {
        assert.deepEqual(Buffer.from(fields[key], "base64"), value);
    }
    assert.throws(() => encodeNativeRegisteredProof({ ...proof, publicValues: Buffer.alloc(2_077) }), /input size/);
    assert.throws(() => verifyNativeRegisteredProof({ ...verifierFixture, path: "verify-registered" }, proof),
        /absolute verifier executable/);
    assert.equal(verifyNativeRegisteredProof(verifierFixture, proof), false);
});

test("native verification requires the executable size and digest from its capture", () => {
    const proof = {
        registryPayload: Buffer.alloc(34_401),
        programVKey: Buffer.alloc(32),
        publicValues: Buffer.of(1),
        wrappedProof: Buffer.alloc(964),
    };
    assert.throws(() => verifyNativeRegisteredProof({ ...verifierFixture, bytes: verifierFixture.bytes + 1 }, proof),
        /verifier executable differs from its captured size/);
    const digest = (verifierFixture.sha256[0] === "0" ? "1" : "0") + verifierFixture.sha256.slice(1);
    assert.throws(() => verifyNativeRegisteredProof({ ...verifierFixture, sha256: digest }, proof),
        /verifier executable differs from its captured SHA-256/);
});

test("the native verifier receipt must bind the exact request", () => {
    const proof = {
        registryPayload: Buffer.alloc(34_401, 1),
        programVKey: Buffer.alloc(32, 2),
        publicValues: Buffer.of(3),
        wrappedProof: Buffer.alloc(964, 4),
    };
    const input = encodeNativeRegisteredProof(proof);
    const digest = createHash("sha256").update(input).digest("hex");
    const receipt = `sp1-plonk-v6.1.0 verified ${digest}\n`;
    assert.doesNotThrow(() => assertNativeVerifierReceipt(input, receipt));
    assert.throws(() => assertNativeVerifierReceipt(input, ""), /Native SP1 verifier returned an invalid receipt/);
    const differentInput = encodeNativeRegisteredProof({ ...proof, publicValues: Buffer.of(4) });
    assert.throws(() => assertNativeVerifierReceipt(differentInput, receipt), /Native SP1 verifier returned an invalid receipt/);
});

function preparedClaimFixture() {
    const policy = {
        chainIdentifier: 1n, genesisHash: "22".repeat(32), domainId: 2,
        stfProgramVKey: encode(3n), registryId: "44".repeat(32), epoch: 5n, maxBatchGas: 100n,
    };
    const checkpoint = {
        chainIdentifier: 1n, genesisHash: Buffer.from(policy.genesisHash, "hex"), domainId: 2,
        preStateRoot: Buffer.alloc(32, 6),
        prefix: {
            nextBatchId: 1n,
            start: { ordinal: 3n, lastGlobalIndex: 10n, hash: { getBytes: () => Buffer.alloc(32, 7) } },
            end: { ordinal: 4n, hash: { getBytes: () => Buffer.alloc(32, 8) } },
        },
    };
    const claim = Buffer.alloc(636);
    claim.write("zeno:settlement-claim:v1\0");
    claim.writeBigUInt64BE(policy.chainIdentifier, 25);
    checkpoint.genesisHash.copy(claim, 33);
    claim.writeUInt32BE(policy.domainId, 65);
    Buffer.from("000200010001", "hex").copy(claim, 69);
    claim.writeBigUInt64BE(checkpoint.prefix.nextBatchId, 75);
    claim[102] = 2;
    Buffer.from(policy.stfProgramVKey + policy.registryId, "hex").copy(claim, 103);
    claim.writeBigUInt64BE(policy.epoch, 167);
    claim.writeBigUInt64BE(3n, 175);
    claim.writeBigUInt64BE(4n, 183);
    checkpoint.prefix.start.hash.getBytes().copy(claim, 207);
    checkpoint.prefix.end.hash.getBytes().copy(claim, 239);
    checkpoint.preStateRoot.copy(claim, 271);
    claim.writeBigUInt64BE(100n, 528);
    claim.writeUInt32BE(1, 536);
    return { claim, selection: { checkpoint, policy } };
}

test("a prepared claim remains bound when a later context opens the same range", () => {
    const { claim, selection } = preparedClaimFixture();
    const before = Buffer.from(claim);
    assert.doesNotThrow(() => assertPreparedValidityClaimAtCheckpoint(claim, selection));
    const retained = {
        ...selection,
        checkpoint: { ...selection.checkpoint, prefix: { ...selection.checkpoint.prefix } },
        policy: { ...selection.policy, maxBatchGas: 150n },
    };
    assert.doesNotThrow(() => assertPreparedValidityClaimAtCheckpoint(claim, retained));
    assert.deepEqual(claim, before);
});

test("a prepared claim must use the current program, registry, epoch and gas budget", () => {
    const { claim, selection } = preparedClaimFixture();
    for (const [change, error] of [
        [{ stfProgramVKey: encode(12n) }, /different program/],
        [{ registryId: "77".repeat(32) }, /different program/],
        [{ epoch: 6n }, /different program/],
        [{ maxBatchGas: 99n }, /active domain policy/],
        [{ chainIdentifier: 7n }, /active domain policy/],
    ]) {
        assert.throws(() => assertPreparedValidityClaimAtCheckpoint(claim, {
            ...selection, policy: { ...selection.policy, ...change },
        }), error);
    }
});

test("a prepared claim must match the authenticated cursor, digests and preceding L2 root", () => {
    const { claim, selection } = preparedClaimFixture();
    const { checkpoint } = selection;
    const { prefix } = checkpoint;
    const changedHash = { getBytes: () => Buffer.alloc(32, 88) };
    const changedPrefixes = [
        { nextBatchId: 2n, start: { ...prefix.start, ordinal: 4n } },
        { start: { ...prefix.start, hash: changedHash } },
        { end: { ...prefix.end, hash: changedHash } },
        { end: { ...prefix.end, ordinal: 5n } },
    ];
    for (const change of [
        ...changedPrefixes.map((fields) => ({ prefix: { ...prefix, ...fields } })),
        { preStateRoot: Buffer.alloc(32, 99) },
        { domainId: 7 },
    ]) {
        assert.throws(() => assertPreparedValidityClaimAtCheckpoint(claim, {
            ...selection, checkpoint: { ...checkpoint, ...change },
        }), /different Settlement batch boundary/);
    }
});

test("the checkpoint recheck rejects a claim outside the prepared wire profile", () => {
    const { claim, selection } = preparedClaimFixture();
    assert.throws(() => assertPreparedValidityClaimAtCheckpoint(claim.subarray(0, -1), selection),
        /asset flow size/);
    claim[495] = 1;
    assert.throws(() => assertPreparedValidityClaimAtCheckpoint(claim, selection), /claim profile/);
});

function submissionBudgetFixture() {
    const momentum = { chainIdentifier: 1, height: 20, hash: "20".repeat(32) };
    const beneficiary = { getBytes: () => Buffer.from("00".repeat(19) + "02", "hex") };
    const budget = {
        capacity: {
            checkpoint: momentum, beneficiary, confirmedFusionPlasma: 136_500n,
            maxBasePlasmaInMomentum: 210_000n, sporkEnforced: true,
            frontier: { version: 3, nextFusionPrice: 1_179n, nextWorkPrice: 1_061n },
        },
        unconfirmedFusionSpent: 2_100n, momentumBasePlasmaUsed: 69_048n,
        workPlasmaBudget: 28_603n, methodPlasma: null,
    };
    return { momentum, budget };
}

test("quotes the exact prepared call with current capacity and distinguishes an unresolved method price", () => {
    const { claim, selection } = preparedClaimFixture();
    const { momentum, budget } = submissionBudgetFixture();
    const before = Buffer.from(claim);
    const estimated = quotePreparedValiditySubmissionAtCheckpoint(claim, selection, momentum, budget);
    assert.equal(estimated.status, "data-floor-only");
    assert.equal(estimated.dataBytes, 1_764);
    assert.equal(estimated.basePlasma, 140_952n);
    assert.equal(estimated.maxBasePlasma, 140_952n);
    assert.equal(estimated.resourceQuote.workPlasma, 28_603n);
    assert.equal(estimated.resourceQuote.requiredDifficulty, 42_904_500n);
    const priced = quotePreparedValiditySubmissionAtCheckpoint(claim, selection, momentum,
        { ...budget, methodPlasma: 140_952n });
    assert.equal(priced.status, "within-budget");
    assert.deepEqual(claim, before);
});

test("reports an over-budget fixed claim and preserves its prepared boundary", () => {
    const { claim, selection } = preparedClaimFixture();
    const { momentum, budget } = submissionBudgetFixture();
    const workShort = quotePreparedValiditySubmissionAtCheckpoint(claim, selection, momentum,
        { ...budget, workPlasmaBudget: 28_602n });
    assert.equal(workShort.status, "over-budget");
    assert.equal(workShort.thresholds.minimumWorkPlasma, 28_603n);
    const capShort = quotePreparedValiditySubmissionAtCheckpoint(claim, selection, momentum,
        { ...budget, methodPlasma: 140_953n });
    assert.equal(capShort.status, "over-budget");
    assert.deepEqual(capShort.thresholds, { status: "momentum-cap-exceeded", requiredMomentumBasePlasma: 140_953n });
    assert.equal(claim.readBigUInt64BE(183), selection.checkpoint.prefix.end.ordinal);
});

test("rejects a stale claim, stale pricing checkpoint or capacity proved for another beneficiary", () => {
    const { claim, selection } = preparedClaimFixture();
    const { momentum, budget } = submissionBudgetFixture();
    assert.throws(() => quotePreparedValiditySubmissionAtCheckpoint(claim, {
        ...selection, policy: { ...selection.policy, epoch: 6n },
    }, momentum, budget), /different program/);
    for (const change of [{ height: 19 }, { hash: "19".repeat(32) }]) {
        assert.throws(() => quotePreparedValiditySubmissionAtCheckpoint(claim, selection, momentum, {
            ...budget, capacity: { ...budget.capacity, checkpoint: { ...momentum, ...change } },
        }), /different checkpoints/);
    }
    assert.throws(() => quotePreparedValiditySubmissionAtCheckpoint(claim, selection, { ...momentum, chainIdentifier: 2 },
        budget), /different chains/);
    assert.throws(() => quotePreparedValiditySubmissionAtCheckpoint(claim, selection, momentum, {
        ...budget, capacity: { ...budget.capacity, beneficiary: { getBytes: () => Buffer.alloc(20, 1) } },
    }), /beneficiary differs from the prepared submitter/);
});
