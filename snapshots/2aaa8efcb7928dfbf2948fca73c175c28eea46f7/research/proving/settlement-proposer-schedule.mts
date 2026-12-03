import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import type { ProposerMember, RoundRobinView } from "../../phase-2/improvements/round-robin-proposer.mts";
import type { CheckpointIdentity, CheckpointProposerSchedule } from "./validity-batch-planning.mts";
import { computeV1StateProjectionRoot, type StateProjectionLimits, type StateProjectionRow } from "./election-state-projection.mts";
import { foldV1MomentumPatch, type MomentumPatch } from "./momentum-state-patch.mts";
import { isReleaseSporkEnforcedAt } from "./release-spork-boundary.mts";
import { replaySettlementExecutorRosterFromState } from "./settlement-executor-roster.mts";

const scheduleTag = Buffer.from("zeno:settlement-proposer-schedule:v1\0", "ascii");
const settlementScheduleKey = "0301b3b6e5adcb4d0cad7fcef33598c6318c6318c0042a";
const settlementTimeoutsKey = "0301b3b6e5adcb4d0cad7fcef33598c6318c6318c0042b";
const settlementActivityKey = "0301b3b6e5adcb4d0cad7fcef33598c6318c6318c0042c";
const maxU64 = (1n << 64n) - 1n;
const parameterBytes = 36;

type ScheduleParameters = Pick<RoundRobinView, "epochLength" | "timeout" | "permissionlessTimeout" | "eligibilityChangedAt">;
type ScheduleRelease = Omit<ScheduleParameters, "eligibilityChangedAt"> & {
    readonly chainIdentifier: number;
    readonly genesisHash: Uint8Array;
    readonly sporkId: string;
    readonly maxMembers: number;
};

interface ScheduleInstallationCheckpoint {
    readonly chainIdentifier: number;
    readonly height: number;
    readonly hash: string;
    readonly version: number;
    readonly stateRoot: Uint8Array;
}

export interface CommittedProposerMember extends ProposerMember {
    readonly executorAddress: string;
}

interface ScheduleSelection {
    readonly checkpoint: CheckpointIdentity & { readonly stateRoot: Uint8Array };
    readonly domainId: number;
    readonly genesisHash: Uint8Array;
    readonly key: Uint8Array;
    readonly maxMembers: number;
    readonly submitterAddress: string;
}

interface ProposerScheduleProofReader {
    read(height: number, key: Uint8Array): Promise<{
        readonly height: number;
        readonly root: { getBytes(): Uint8Array };
        readonly value: Uint8Array | null;
    }>;
}

function fixedHex(value: string, bytes: number) {
    return typeof value === "string" && value.length === bytes * 2 && !/[^0-9a-f]/.test(value);
}

export function settlementProposerScheduleKey(): Buffer {
    return Buffer.from(settlementScheduleKey, "hex");
}

export function settlementProposerTimeoutsKey(): Buffer {
    return Buffer.from(settlementTimeoutsKey, "hex");
}

export function settlementProposerActivityKey(): Buffer {
    return Buffer.from(settlementActivityKey, "hex");
}

export function encodeSettlementProposerActivity(members: readonly Pick<ProposerMember, "active">[]): Buffer {
    const activity = Buffer.alloc(4 + members.length);
    activity.writeUInt32BE(members.length);
    for (const [i, member] of members.entries()) activity[i + 4] = Number(member.active);
    return activity;
}

export function encodeSettlementProposerTimeouts(members: readonly ProposerMember[]): Buffer {
    const marked = members.filter(({ timedOut }) => timedOut);
    const count = Buffer.alloc(4);
    count.writeUInt32BE(marked.length);
    return Buffer.concat([count, ...marked.map(({ key }) => Buffer.from(key, "hex"))]);
}

/** Reconstruct the committed flags in the current registry's canonical member order. */
export function restoreSettlementProposerMembers(
    roster: readonly Omit<CommittedProposerMember, "timedOut">[], activity: Buffer | null, timeouts: Buffer | null,
): CommittedProposerMember[] {
    if (activity !== null && (activity.length !== 4 + roster.length || activity.readUInt32BE() !== roster.length ||
        activity.subarray(4).some((byte) => byte > 1))) {
        throw new Error("Invalid Settlement proposer activity row");
    }
    const marked = new Set<string>();
    if (timeouts !== null) {
        if (timeouts.length < 4 || timeouts.length > 4 + 32 * roster.length || (timeouts.length - 4) % 32 !== 0) {
            throw new Error("Invalid Settlement proposer timeout row");
        }
        for (let i = 4; i < timeouts.length; i += 32) marked.add(timeouts.toString("hex", i, i + 32));
    }
    const members = roster.map(({ key, executorAddress, active }, i) => ({
        key, executorAddress, active: activity === null ? active : activity[i + 4] === 1, timedOut: marked.has(key),
    }));
    if (timeouts !== null && !timeouts.equals(encodeSettlementProposerTimeouts(members))) {
        throw new Error("Invalid Settlement proposer timeout row");
    }
    return members;
}

/** Canonically encode the compact draft schedule and its complete roster digest. */
export function encodeSettlementProposerSchedule(
    chainIdentifier: bigint, genesisHash: Uint8Array, parameters: ScheduleParameters, members: readonly CommittedProposerMember[],
): Buffer {
    const { epochLength, timeout, permissionlessTimeout, eligibilityChangedAt } = parameters;
    for (const value of [chainIdentifier, epochLength, timeout, permissionlessTimeout ?? 0n, eligibilityChangedAt]) {
        if (typeof value !== "bigint" || value < 0n || value > maxU64) throw new RangeError("Invalid proposer schedule u64");
    }
    if (epochLength === 0n || (permissionlessTimeout !== undefined && permissionlessTimeout <= timeout)) {
        throw new RangeError("Invalid proposer epoch or permissionless timeout");
    }
    if (genesisHash.length !== 32 || members.length > 0xffff_ffff) throw new RangeError("Invalid proposer schedule scope");

    const chain = Buffer.alloc(8);
    chain.writeBigUInt64BE(chainIdentifier);
    const fields = Buffer.alloc(parameterBytes);
    fields.writeBigUInt64BE(epochLength, 0);
    fields.writeBigUInt64BE(timeout, 8);
    fields.writeBigUInt64BE(permissionlessTimeout ?? 0n, 16);
    fields.writeBigUInt64BE(eligibilityChangedAt, 24);
    fields.writeUInt32BE(members.length, 32);
    const digest = createHash("sha3-256").update(scheduleTag).update(chain).update(genesisHash).update(fields);
    let previous = "";
    for (const { key, executorAddress, active, timedOut } of members) {
        if (!fixedHex(key, 32) || !fixedHex(executorAddress, 20) ||
            typeof active !== "boolean" || typeof timedOut !== "boolean") {
            throw new Error("Invalid proposer member fields");
        }
        if (key <= previous) throw new Error("Proposer members must follow strict key order");
        previous = key;
        digest.update(Buffer.from(key, "hex"));
        digest.update(Buffer.from(executorAddress, "hex"));
        digest.update(Buffer.of(Number(active), Number(timedOut)));
    }
    return Buffer.concat([fields, digest.digest()]);
}

/** Verify the three-row install against adjacent authenticated V1 checkpoints and an optional committed patch. */
export function verifyDraftProposerScheduleInstallation(
    before: ScheduleInstallationCheckpoint,
    after: ScheduleInstallationCheckpoint & { readonly previousHash: string; readonly changesHash?: Uint8Array },
    release: ScheduleRelease, rows: readonly StateProjectionRow[], limits: StateProjectionLimits,
    patch?: MomentumPatch,
) {
    const { chainIdentifier, height, version, hash } = before;
    if (version !== 3 || after.version !== version ||
        !Number.isSafeInteger(chainIdentifier) || chainIdentifier < 1 ||
        chainIdentifier !== release.chainIdentifier || chainIdentifier !== after.chainIdentifier ||
        !Number.isSafeInteger(height) || height < 2 || !Number.isSafeInteger(after.height) || after.height !== height + 1 ||
        !fixedHex(hash, 32) || !fixedHex(after.hash, 32) || after.previousHash !== hash) {
        throw new Error("Proposer installation requires adjacent authenticated V1 checkpoints on the selected chain");
    }
    const genesisHash = Buffer.from(release.genesisHash);
    if (genesisHash.length !== 32 || !genesisHash.some(Boolean) ||
        !fixedHex(release.sporkId, 32) || release.sporkId === "0".repeat(64)) {
        throw new Error("Invalid proposer schedule release context");
    }
    const roster = replaySettlementExecutorRosterFromState(before, rows, limits);
    if (!isReleaseSporkEnforcedAt(rows, Buffer.from(release.sporkId, "hex"), BigInt(height))) {
        throw new Error("The selected proposer release spork is not enforced at the installation boundary");
    }
    const keys = [settlementProposerScheduleKey(), settlementProposerTimeoutsKey(), settlementProposerActivityKey()];
    if (rows.some(({ key }) => keys.some((reserved) => reserved.equals(key)))) {
        throw new Error("The draft proposer schedule storage is already occupied");
    }
    if (!Number.isSafeInteger(release.maxMembers) || release.maxMembers < 0 || roster.length > release.maxMembers) {
        throw new RangeError("Proposer schedule member limit exceeded");
    }
    const members = roster.map((member) => ({ ...member, timedOut: false }));
    const parameters = { epochLength: release.epochLength, timeout: release.timeout,
        permissionlessTimeout: release.permissionlessTimeout, eligibilityChangedAt: BigInt(after.height) };
    const additions = [
        { key: keys[0], value: encodeSettlementProposerSchedule(BigInt(chainIdentifier), genesisHash, parameters, members) },
        { key: keys[1], value: encodeSettlementProposerTimeouts(members) },
        { key: keys[2], value: encodeSettlementProposerActivity(members) },
    ];
    if (patch === undefined) {
        if (!computeV1StateProjectionRoot([...rows, ...additions], limits).equals(after.stateRoot)) {
            throw new Error("Proposer installation differs from the authenticated child StateRoot");
        }
        return additions;
    }
    if (after.changesHash?.length !== 32) throw new Error("Proposer installation requires an authenticated ChangesHash");
    const childRows = foldV1MomentumPatch(rows, after.changesHash, patch);
    const childRoster = replaySettlementExecutorRosterFromState(after, childRows, limits);
    if (childRoster.length !== roster.length || childRoster.some((member, i) =>
        member.key !== roster[i].key || member.executorAddress !== roster[i].executorAddress)) {
        throw new Error("Executor keys or addresses changed at the proposer installation boundary");
    }
    for (const { key, value } of additions) {
        if (!childRows.find((row) => row.key.equals(key))?.value.equals(value)) {
            throw new Error("Committed momentum patch differs from the required proposer installation rows");
        }
    }
    return additions;
}

/** Open the draft schedule with a proof reader already bound to the trusted V1 header. */
export async function readSettlementProposerScheduleAtCheckpoint(
    selection: ScheduleSelection, supplied: readonly CommittedProposerMember[], state: ProposerScheduleProofReader,
): Promise<Omit<CheckpointProposerSchedule, "members"> & { readonly members: readonly CommittedProposerMember[] }> {
    const { domainId, maxMembers, submitterAddress } = selection;
    const { chainIdentifier, height, hash } = selection.checkpoint;
    if (!Number.isSafeInteger(maxMembers) || maxMembers < 0 || supplied.length > maxMembers) {
        throw new RangeError("Proposer schedule member limit exceeded");
    }
    if (!Number.isSafeInteger(chainIdentifier) || !Number.isSafeInteger(height) || height < 1 ||
        !Number.isInteger(domainId) || domainId < 0 || domainId > 0xffff_ffff || !fixedHex(submitterAddress, 20)) {
        throw new RangeError("Invalid proposer checkpoint, domain or submitter");
    }
    const checkpoint = { chainIdentifier, height, hash: hash.toString() };
    const stateRoot = Buffer.from(selection.checkpoint.stateRoot);
    const genesisHash = Buffer.from(selection.genesisHash);
    if (!fixedHex(checkpoint.hash, 32) || stateRoot.length !== 32 || stateRoot.every((byte) => byte === 0) ||
        genesisHash.length !== 32 || selection.key.length === 0) {
        throw new RangeError("Invalid proposer checkpoint root or storage scope");
    }
    const members = supplied.map((member) => ({ ...member }));
    const row = await state.read(height, Buffer.from(selection.key));
    if (row.height !== height || !stateRoot.equals(row.root.getBytes())) {
        throw new Error("Proposer schedule proof uses a different checkpoint");
    }
    const parameters = decodeSettlementProposerSchedule(row.value, BigInt(height));
    const value = Buffer.from(row.value!);
    const expected = encodeSettlementProposerSchedule(BigInt(chainIdentifier), genesisHash, parameters, members);
    if (!value.equals(expected)) throw new Error("Proposer schedule commitment mismatch");
    const submitter = members.find((member) => member.active && member.executorAddress === submitterAddress)?.key ?? null;
    return { checkpoint, domainId, ...parameters, members, submitter };
}

/** Decode timing from a schedule row proved at the selected checkpoint. */
export function decodeSettlementProposerSchedule(raw: Uint8Array | null, height: bigint): ScheduleParameters {
    if (raw === null || raw.length !== parameterBytes + 32 || !raw.subarray(parameterBytes).some(Boolean)) {
        throw new Error("Proposer schedule is missing or malformed");
    }
    const value = Buffer.from(raw);
    const epochLength = value.readBigUInt64BE(0);
    const timeout = value.readBigUInt64BE(8);
    const permissionlessTimeout = value.readBigUInt64BE(16) || undefined;
    const eligibilityChangedAt = value.readBigUInt64BE(24);
    if (epochLength === 0n || (permissionlessTimeout !== undefined && permissionlessTimeout <= timeout)) {
        throw new Error("Invalid proposer epoch or permissionless timeout");
    }
    if (eligibilityChangedAt > height) throw new Error("Proposer eligibility change is after the checkpoint");
    return { epochLength, timeout, permissionlessTimeout, eligibilityChangedAt };
}
