import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { test } from "node:test";
import {
    readHistoricalValidityVerifier, settlementAcceptanceContext,
    type ConfirmedSettlementReceive, type HistoricalValidityPolicy,
} from "./validity-acceptance-history.mts";

const chainIdentifier = 100n;
const domainId = 7;
const genesisHash = "01".repeat(32);
const programVKey = "02".repeat(32);
const acknowledgedMomentum = { height: 108n, hash: "03".repeat(32) };
const confirmingMomentum = { height: 109n, hash: "04".repeat(32) };
const first: ConfirmedSettlementReceive = {
    chainIdentifier, acknowledgedMomentum, confirmingMomentum,
    receive: { height: 16n, hash: "0a".repeat(32) },
    settlementPredecessor: { height: 15n, hash: "08".repeat(32) },
};
const second: ConfirmedSettlementReceive = {
    chainIdentifier, acknowledgedMomentum, confirmingMomentum,
    receive: { height: 19n, hash: "0b".repeat(32) },
    settlementPredecessor: { height: 18n, hash: "09".repeat(32) },
};

function makePolicy(receipt: ConfirmedSettlementReceive, epoch = 4n, keyByte = 5): HistoricalValidityPolicy {
    const registryPayload = Buffer.alloc(34_401, keyByte);
    registryPayload[0] = 1;
    const registryId = createHash("sha3-256").update("zeno:validity-verifier:v1\0").update(registryPayload).digest("hex");
    return {
        context: settlementAcceptanceContext(receipt), genesisHash, domainId, executionProfile: 2,
        submissionsPaused: false, stfProgramVKey: programVKey, registryId, epoch,
        activationHeight: acknowledgedMomentum.height, maxBatchGas: 500n, registryPayload,
    };
}

function makeClaim(policy: HistoricalValidityPolicy, gas = 500n): Buffer {
    const claim = Buffer.alloc(540);
    claim.write("zeno:settlement-claim:v1\0", "ascii");
    claim.writeBigUInt64BE(chainIdentifier, 25);
    claim.write(policy.genesisHash, 33, "hex");
    claim.writeUInt32BE(policy.domainId, 65);
    claim.writeUInt16BE(2, 69);
    claim.writeUInt16BE(1, 71);
    claim.writeUInt16BE(1, 73);
    claim.write(policy.stfProgramVKey, 103, "hex");
    claim.write(policy.registryId, 135, "hex");
    claim.writeBigUInt64BE(policy.epoch, 167);
    claim.writeBigUInt64BE(gas, 528);
    return claim;
}

const old = makePolicy(first);
const rotated = makePolicy(second, 5n, 6);

test("R8 uses the authenticated account base even when a receive includes descendants", () => {
    const predecessor = { height: 13n, hash: "0c".repeat(32) };
    const receipt = { ...first, settlementPredecessor: predecessor };
    assert.deepEqual(settlementAcceptanceContext(receipt), { chainIdentifier, acknowledgedMomentum, settlementPredecessor: predecessor });
    assert.throws(() => settlementAcceptanceContext({ ...first, settlementPredecessor: first.receive }), /historical block order/);
    assert.throws(() => settlementAcceptanceContext({ ...first, confirmingMomentum: acknowledgedMomentum }), /historical block order/);
});

test("R8 resolves independent wrapper epochs under the same acknowledged momentum", async () => {
    const snapshots = new Map([old, rotated].map((view) => [view.context.settlementPredecessor.hash, view]));
    const read = (ctx: typeof old.context, domain: number) => {
        assert.equal(domain, domainId);
        assert.deepEqual(ctx.acknowledgedMomentum, acknowledgedMomentum);
        return snapshots.get(ctx.settlementPredecessor.hash) ?? null;
    };
    for (const [receipt, view] of [[first, old], [second, rotated], [first, old]] as const) {
        const claim = makeClaim(view);
        const result = await readHistoricalValidityVerifier(receipt, acknowledgedMomentum.height, claim, read);
        assert.deepEqual(result.context, view.context);
        assert.equal(result.stfProgramVKey, programVKey);
        assert.equal(result.registryId, view.registryId);
        assert.equal(result.epoch, view.epoch);
        assert.deepEqual(result.publicValues, claim);
        assert.deepEqual(result.vkRoot, view.registryPayload.subarray(1, 33));
        assert.deepEqual(result.wrapKey, view.registryPayload.subarray(33));
    }
});

test("R8 matches a separate domain rekey with the same wrapper", async () => {
    const rekeyed = { ...old, stfProgramVKey: "0d".repeat(32) };
    const result = await readHistoricalValidityVerifier(first, 108n, makeClaim(rekeyed), () => rekeyed);
    assert.equal(result.stfProgramVKey, rekeyed.stfProgramVKey);
    assert.equal(result.registryId, old.registryId);
    await assert.rejects(readHistoricalValidityVerifier(first, 108n, makeClaim(old), () => rekeyed), /keys or epoch/);
});

test("R8 uses the acknowledged height for activation and enforces the recorded pause and gas cap", async () => {
    await assert.rejects(readHistoricalValidityVerifier(first, 109n, makeClaim(old), () => old), /submission height/);
    const inactive = { ...old, activationHeight: 109n };
    const paused = { ...old, submissionsPaused: true };
    const legacy = { ...old, executionProfile: 0 };
    for (const view of [inactive, paused, legacy]) {
        await assert.rejects(readHistoricalValidityVerifier(first, 108n, makeClaim(old), () => view), /does not permit/);
    }
    await assert.rejects(readHistoricalValidityVerifier(first, 108n, makeClaim(old, 501n), () => old), /does not permit/);
});
