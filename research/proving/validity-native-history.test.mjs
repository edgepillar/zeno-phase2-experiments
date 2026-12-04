import assert from "node:assert/strict";
import { readFile, stat } from "node:fs/promises";
import { test } from "node:test";
import {
    readHistoricalValidityVerifier,
    settlementAcceptanceContext,
} from "./validity-acceptance-history.mts";

const position = ({ height, hash }) => ({ height: BigInt(height), hash });
const genesisHash = "01".repeat(32);
const confirmingMomentum = { height: 109n, hash: "04".repeat(32) };

function claimFor(policy) {
    const claim = Buffer.alloc(540);
    claim.write("zeno:settlement-claim:v1\0", "ascii");
    claim.writeBigUInt64BE(policy.context.chainIdentifier, 25);
    claim.write(policy.genesisHash, 33, "hex");
    claim.writeUInt32BE(policy.domainId, 65);
    claim.writeUInt16BE(2, 69);
    claim.writeUInt16BE(1, 71);
    claim.writeUInt16BE(1, 73);
    claim.write(policy.stfProgramVKey, 103, "hex");
    claim.write(policy.registryId, 135, "hex");
    claim.writeBigUInt64BE(policy.epoch, 167);
    claim.writeBigUInt64BE(500n, 528);
    return claim;
}

test("R8 consumes historical verifier policy decoded by the native account store", async (t) => {
    const path = process.env.R8_HISTORY_EXPORT;
    if (!path) {
        t.skip("Set R8_HISTORY_EXPORT to the native account-store fixture");
        return;
    }
    const info = await stat(path);
    assert.ok(info.isFile() && info.size <= 128 * 1024);
    const records = JSON.parse(await readFile(path, "utf8"));
    assert.deepEqual(records.map(({ Epoch }) => Epoch), [4, 5]);
    assert.deepEqual(records.map(({ Predecessor }) => Predecessor.height), [1, 4]);
    assert.deepEqual(records.map(({ Receive }) => Receive.height), [3, 6]);
    assert.deepEqual(records[0].AcknowledgedMomentum, records[1].AcknowledgedMomentum);
    assert.equal(records[0].ProgramKey, records[1].ProgramKey);
    assert.notEqual(records[0].RegistryID, records[1].RegistryID);

    const fixtures = records.map((record) => {
        const receipt = {
            chainIdentifier: BigInt(record.ChainIdentifier),
            acknowledgedMomentum: position(record.AcknowledgedMomentum),
            confirmingMomentum,
            receive: position(record.Receive),
            settlementPredecessor: position(record.Predecessor),
        };
        const policy = {
            context: settlementAcceptanceContext(receipt),
            genesisHash,
            domainId: record.DomainID,
            executionProfile: record.ExecutionProfile,
            submissionsPaused: false,
            stfProgramVKey: record.ProgramKey,
            registryId: record.RegistryID,
            epoch: BigInt(record.Epoch),
            activationHeight: receipt.acknowledgedMomentum.height,
            maxBatchGas: 500n,
            registryPayload: Buffer.from(record.RegistryPayload, "base64"),
        };
        return { receipt, policy };
    });
    const byPredecessor = new Map(fixtures.map(({ policy }) => [policy.context.settlementPredecessor.hash, policy]));
    for (const { receipt, policy } of [...fixtures, fixtures[0]]) {
        const selected = await readHistoricalValidityVerifier(
            receipt,
            receipt.acknowledgedMomentum.height,
            claimFor(policy),
            (context) => byPredecessor.get(context.settlementPredecessor.hash) ?? null,
        );
        assert.equal(selected.epoch, policy.epoch);
        assert.equal(selected.registryId, policy.registryId);
        assert.equal(selected.stfProgramVKey, policy.stfProgramVKey);
        assert.deepEqual(selected.vkRoot, policy.registryPayload.subarray(1, 33));
        assert.deepEqual(selected.wrapKey, policy.registryPayload.subarray(33));
    }
});
