import { createHash } from "node:crypto";
import { verifyElectionBoundary } from "./election-roster.mts";
import type { ElectionBoundaryHeader, ElectionClock, ElectionPillar } from "./election-roster.mts";
import { computeFullDepthStateRoot } from "./full-depth-state-root.mts";

const zero = Buffer.alloc(32);
const addressSize = 20;
const accountSubPrefix = 1 + addressSize;
const abiWord = 32;
const pillarStorage = Buffer.from("0301b3b6e5adcb4c127ffd198c6318c6318c6318c604", "hex");
const znn = Buffer.from("14e66318c6318c6318c6", "hex");

export interface StateProjectionRow {
    readonly key: Buffer;
    readonly value: Buffer;
}

export interface StateProjectionLimits {
    readonly maxLeaves: number;
    readonly maxBytes: number;
}

type StateRootBoundary = ElectionBoundaryHeader & { readonly version: number; readonly stateRoot: string };

function digest(value: Buffer): Buffer {
    return createHash("sha3-256").update(value).digest();
}

export function isV1ProjectionKey(key: Uint8Array): boolean {
    return key[0] === 3 && (key[accountSubPrefix] === 3 || key[accountSubPrefix] === 4);
}

/** Validate and sort the hashed paths of the nonempty momentum projection. */
export function prepareV1StateProjection(rows: readonly StateProjectionRow[], limits: StateProjectionLimits) {
    if (!Number.isSafeInteger(limits.maxLeaves) || limits.maxLeaves < 1
        || !Number.isSafeInteger(limits.maxBytes) || limits.maxBytes < 1) {
        throw new RangeError("Invalid state projection limits");
    }
    if (rows.length > limits.maxLeaves) throw new RangeError("State projection leaf limit exceeded");
    let remainingBytes = limits.maxBytes;
    const leaves = rows.map(({ key, value }) => {
        remainingBytes -= key.length + value.length;
        if (remainingBytes < 0) throw new RangeError("State projection byte limit exceeded");
        if (!isV1ProjectionKey(key) || value.length === 0) {
            throw new Error("Row is outside the nonempty V1 state projection");
        }
        const path = digest(key);
        return { path, value };
    }).sort((a, b) => Buffer.compare(a.path, b.path));
    for (let i = 1; i < leaves.length; i++) {
        if (leaves[i - 1].path.equals(leaves[i].path)) throw new Error("Duplicate projected state path");
    }
    return leaves;
}

/** Rebuild the native V1 root from every nonempty row in the momentum projection. */
export function computeV1StateProjectionRoot(rows: readonly StateProjectionRow[], limits: StateProjectionLimits): Buffer {
    return computeFullDepthStateRoot(prepareV1StateProjection(rows, limits));
}

function readUint(value: Buffer): bigint {
    return BigInt(`0x${value.toString("hex")}`);
}

/** Read the one dynamic Pillar name in a Go storage variable. */
export function decodeProjectedPillarName(value: Buffer, words: number): string {
    const offset = words * abiWord;
    const start = offset + abiWord;
    if (value.length < start || readUint(value.subarray(0, abiWord)) !== BigInt(offset)) {
        throw new Error("Invalid Pillar storage name offset");
    }
    const size = readUint(value.subarray(offset, start));
    if (size < 1n || size > 40n) throw new Error("Invalid Pillar storage name length");
    const end = start + Number(size);
    const name = value.subarray(start, end);
    if (value.length !== start + Math.ceil(Number(size) / abiWord) * abiWord
        || value.subarray(end).some((byte) => byte !== 0) || name.some((byte) => byte > 127)) {
        throw new Error("Invalid Pillar storage name bytes");
    }
    return name.toString("ascii");
}

/**
 * Derive the complete roster after opening the selected StateRoot against every projected row.
 * The caller supplies both headers from its authenticated checkpoint chain.
 */
export function replayElectionRosterFromState(
    clock: ElectionClock, tick: bigint, before: StateRootBoundary, after: ElectionBoundaryHeader,
    rows: readonly StateProjectionRow[], limits: StateProjectionLimits,
): ElectionPillar[] {
    const proof = verifyElectionBoundary(clock, tick, before, after);
    if (proof.version !== 3 || !/^[0-9a-f]{64}$/.test(proof.stateRoot) || proof.stateRoot === zero.toString("hex")) {
        throw new Error("Election projection requires an authenticated V1 StateRoot");
    }
    if (computeV1StateProjectionRoot(rows, limits).toString("hex") !== proof.stateRoot) {
        throw new Error("Election projection does not match the selected StateRoot");
    }

    const pillars = new Map<string, { producingAddress: string; weightBaseUnits: bigint }>();
    const delegations = new Map<string, string>();
    const balances = new Map<string, bigint>();
    for (const { key, value } of rows) {
        if (key[accountSubPrefix] === 3 && key.subarray(accountSubPrefix + 1).equals(znn)) {
            balances.set(key.subarray(1, accountSubPrefix).toString("hex"), readUint(value));
            continue;
        }
        if (!key.subarray(0, pillarStorage.length).equals(pillarStorage)) continue;
        const field = key[pillarStorage.length];
        const suffix = key.subarray(pillarStorage.length + 1);
        if (field === 1) {
            const name = decodeProjectedPillarName(value, 10);
            if (!digest(Buffer.from(name, "ascii")).equals(suffix)) throw new Error("Pillar registration key mismatch");
            const revokeTime = value.readBigInt64BE(7 * abiWord - 8);
            if (revokeTime === 0n) {
                const producingAddress = value.subarray(2 * abiWord - addressSize, 2 * abiWord).toString("hex");
                pillars.set(name, { producingAddress, weightBaseUnits: 0n });
            }
        } else if (field === 4) {
            if (suffix.length !== addressSize) throw new Error("Invalid Pillar delegation backer key");
            delegations.set(suffix.toString("hex"), decodeProjectedPillarName(value, 1));
        }
    }

    for (const [backer, name] of delegations) {
        const pillar = pillars.get(name);
        if (pillar) pillar.weightBaseUnits += balances.get(backer) ?? 0n;
    }
    return [...pillars].map(([name, values]) => ({ name, ...values })).sort((a, b) => {
        if (a.weightBaseUnits !== b.weightBaseUnits) return a.weightBaseUnits > b.weightBaseUnits ? -1 : 1;
        return a.name < b.name ? -1 : Number(a.name > b.name);
    });
}
