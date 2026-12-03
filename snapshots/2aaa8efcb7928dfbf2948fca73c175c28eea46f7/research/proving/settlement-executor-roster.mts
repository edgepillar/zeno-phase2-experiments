import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import {
    computeV1StateProjectionRoot, decodeProjectedPillarName, type StateProjectionLimits, type StateProjectionRow,
} from "./election-state-projection.mts";

const executorStorage = Buffer.from("0301b3b6e5adcb4d0cad7fcef33598c6318c6318c0040c", "hex");
const pillarRegistrationStorage = Buffer.from("0301b3b6e5adcb4c127ffd198c6318c6318c6318c60401", "hex");

interface RosterStateRoot {
    readonly version: number;
    readonly height: number;
    readonly stateRoot: Uint8Array;
}

export function settlementExecutorTreeKeys(pillarHash: Uint8Array) {
    return {
        executor: Buffer.concat([executorStorage, pillarHash]),
        registration: Buffer.concat([pillarRegistrationStorage, pillarHash]),
    };
}

function nameHash(name: string) {
    return createHash("sha3-256").update(name, "ascii").digest();
}

/** Open every registered executor and its active status against a trusted V1 StateRoot. */
export function replaySettlementExecutorRosterFromState(
    checkpoint: RosterStateRoot, rows: readonly StateProjectionRow[], limits: StateProjectionLimits,
) {
    const root = Buffer.from(checkpoint.stateRoot);
    if (checkpoint.version !== 3 || !Number.isSafeInteger(checkpoint.height) || checkpoint.height < 1 ||
        root.length !== 32 || root.every((byte) => byte === 0)) {
        throw new Error("Executor projection requires an authenticated V1 StateRoot");
    }
    if (!computeV1StateProjectionRoot(rows, limits).equals(root)) {
        throw new Error("Executor projection does not match the selected StateRoot");
    }
    const activePillars = new Set<string>();
    for (const { key, value } of rows) {
        if (!key.subarray(0, pillarRegistrationStorage.length).equals(pillarRegistrationStorage)) continue;
        const hash = nameHash(decodeProjectedPillarName(value, 10));
        if (!key.subarray(pillarRegistrationStorage.length).equals(hash)) throw new Error("Pillar registration key mismatch");
        if (value.subarray(192, 224).every((byte) => byte === 0)) activePillars.add(hash.toString("hex"));
    }
    const members = [];
    for (const { key, value } of rows) {
        if (!key.subarray(0, executorStorage.length).equals(executorStorage)) continue;
        const pillarName = decodeProjectedPillarName(value, 4);
        const hash = nameHash(pillarName);
        if (!key.subarray(executorStorage.length).equals(hash)) throw new Error("Settlement executor member key mismatch");
        const registrationHeight = value.readBigUInt64BE(88);
        if (value.subarray(32, 44).some(Boolean) || value.subarray(64, 88).some(Boolean) ||
            value.subarray(96, 127).some(Boolean) || registrationHeight > BigInt(checkpoint.height)) {
            throw new Error("Invalid Settlement executor member row");
        }
        const memberKey = hash.toString("hex");
        members.push({
            key: memberKey, pillarName, executorAddress: value.toString("hex", 44, 64), registrationHeight,
            active: value[127] === 0 && activePillars.has(memberKey),
        });
    }
    return members.sort((left, right) => left.key < right.key ? -1 : Number(left.key > right.key));
}
