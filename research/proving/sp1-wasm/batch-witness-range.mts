import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { inputKinds, type BudgetInput } from "../batch-budget.mts";
import { isSettlementAssetId, readSettlementWithdrawalDebits } from "../settlement-asset-flow.mts";
import type { HistoricalValidityBatchRecord, ValidityReplayClaimInputs } from "../validity-acceptance-history.mts";

const batchTags = {
    1: Buffer.from("zeno:admitted-batch-witness:v1\0"),
    2: Buffer.from("zeno:admitted-batch-witness:v2\0"),
};
const admissionTag = Buffer.from("zeno:admission-witness:v1\0");
const genesisTag = Buffer.from("zeno:input-prefix:genesis:v1\0");
const linkTag = Buffer.from("zeno:input-prefix:link:v1\0");
export const maxWitnessBytes = 8 << 20;
const maxCodeBytes = 1 << 20;
const maxStateValueBytes = 16 << 10;
const maxAssetFootprint = 16;
const maxBatchInputs = 64n;

type BatchVersion = keyof typeof batchTags;

export interface BatchWitnessRange {
    readonly start: bigint;
    readonly end: bigint;
    readonly batchId?: bigint;
    readonly version?: BatchVersion;
}

/** Values authenticated by the caller at a single Settlement checkpoint. */
export interface SettlementBatchCheckpoint {
    readonly chainIdentifier: bigint;
    readonly genesisHash: Uint8Array;
    readonly domainId: number;
    readonly preStateRoot: Uint8Array;
    readonly prefix: {
        readonly nextBatchId: bigint;
        readonly start: {
            readonly ordinal: bigint;
            readonly hash: { getBytes(): Uint8Array };
            readonly lastGlobalIndex: bigint;
        };
        readonly end: { readonly ordinal: bigint; readonly hash: { getBytes(): Uint8Array } };
    };
}

type AdmissionPrefixCheckpoint = Pick<SettlementBatchCheckpoint, "chainIdentifier" | "genesisHash" | "domainId"> & {
    readonly prefix: Pick<SettlementBatchCheckpoint["prefix"], "start" | "end">;
};

type ReplayBoundary = SettlementBatchCheckpoint["prefix"]["start"];

interface AdmissionReplayCheckpoint {
    readonly checkpoint: { readonly chainIdentifier: number; readonly height: number };
    readonly domainId: number;
    readonly genesisHash: { getBytes(): Uint8Array };
    readonly nextGlobalIndex: bigint;
    readonly admittedTip: ReplayBoundary;
}

interface SettlementReplayCheckpoint extends AdmissionReplayCheckpoint {
    readonly checkpoint: ReplayCheckpointIdentity;
    readonly consumed: ReplayBoundary;
    readonly nextBatchId: bigint;
    readonly sweptThrough: bigint;
    readonly collectedFees: bigint;
    readonly accruedFees: bigint;
}

interface ReplayCheckpointIdentity {
    readonly chainIdentifier: number;
    readonly height: number;
    readonly hash: { getBytes(): Uint8Array };
}

interface ReplayAssetScope {
    readonly checkpoint: ReplayCheckpointIdentity;
    readonly domainId: number;
    readonly assetId: { getBytes(): Uint8Array };
}

type ReadReplayDeposit = (domainId: number, assetId: string) => Promise<ReplayAssetScope & {
    readonly cumulativeDeposited: bigint;
}>;

type ReadReplayCustody = (domainId: number, assetId: string) => Promise<ReplayAssetScope & {
    readonly totalDeposited: bigint;
    readonly pendingWithdrawalReserve: bigint;
    readonly totalReleased: bigint;
}>;

type ReplayBatchRow = Pick<HistoricalValidityBatchRecord,
    "checkpoint" | "domainId" | "batchId" | "firstInputSeq" | "lastInputSeq" | "preStateRoot" | "postStateRoot" | "inputRoot">;
type ReplayBatchWithAssetFlow = ReplayBatchRow & Pick<HistoricalValidityBatchRecord, "assetFlowSummary">;
type CalculateReplayInputRoot = (inputs: readonly Uint8Array[]) => { getBytes(): Uint8Array };

interface ReplayBatchBootstrap {
    readonly checkpoint: ReplayCheckpointIdentity;
    readonly domainId: number;
    readonly initialStateRoot: Uint8Array;
}

type ReplayBatchAnchor = ReplayBatchBootstrap | ReplayBatchRow;

interface ConsumedReplayInput {
    readonly input: Buffer;
    readonly kind: number;
    readonly globalIndex: bigint;
    readonly fee: bigint;
    readonly authorizedGas: bigint;
    readonly ordinal: bigint;
    readonly startPrefixHash: Buffer;
    readonly endPrefixHash: Buffer;
}

type ConsumedAdmission = (record: ConsumedReplayInput) => void;

interface DaRecord {
    readonly globalInputIndex: bigint;
    readonly inputData: Uint8Array;
    readonly witnesses: readonly { readonly value: Uint8Array | null; readonly proof: Uint8Array }[];
    readonly executionResult: Uint8Array;
    readonly deployChunkData: Uint8Array | null;
}

export type DecodeDaBundle = (bytes: Uint8Array) => readonly DaRecord[];

export type ObserveWitnessReplayInput = (input: {
    readonly ordinal: bigint;
    readonly depositAssetId: string | undefined;
    readonly executionResult: Uint8Array;
}) => void;

export class FirstInputWitnessTooLarge extends RangeError {
    readonly requiredBytes: number;

    constructor(requiredBytes: number) {
        super("First pending input exceeds the batch witness byte limit");
        this.requiredBytes = requiredBytes;
    }
}

class Reader {
    offset = 0;
    readonly bytes: Buffer;

    constructor(bytes: Buffer) {
        this.bytes = bytes;
    }

    take(size: number): Buffer {
        const end = this.offset + size;
        if (end > this.bytes.length) throw new Error("Truncated batch witness field");
        const field = this.bytes.subarray(this.offset, end);
        this.offset = end;
        return field;
    }

    sized(maxBytes: number): Buffer {
        const size = this.take(4).readUInt32BE();
        if (size > maxBytes) throw new Error("Oversized batch witness field");
        return this.take(size);
    }

    finish(): void {
        if (this.offset !== this.bytes.length) throw new Error("Trailing batch witness bytes");
    }
}

function hash(...fields: Buffer[]): Buffer {
    const digest = createHash("sha3-256");
    for (const field of fields) digest.update(field);
    return digest.digest();
}

function u64(value: bigint): Buffer {
    const field = Buffer.alloc(8);
    field.writeBigUInt64BE(value);
    return field;
}

function sized(value: Buffer): Buffer {
    const field = Buffer.alloc(4);
    field.writeUInt32BE(value.length);
    return Buffer.concat([field, value]);
}

function startsWith(bytes: Buffer, prefix: Buffer): boolean {
    return bytes.subarray(0, prefix.length).equals(prefix);
}

function usesDeploymentCommitment(version: BatchVersion, kind: number): boolean {
    return version === 2 && (kind === 4 || kind === 5);
}

function readAdmissions(bytes: Buffer, version: BatchVersion) {
    const reader = new Reader(bytes);
    if (!reader.take(admissionTag.length).equals(admissionTag)) throw new Error("Invalid admission witness tag");
    const context = reader.take(44);
    const domainId = context.readUInt32BE(40);
    const start = reader.take(8).readBigUInt64BE();
    let digest = reader.take(32);
    let lastGlobalIndex = reader.take(8).readBigUInt64BE();
    const end = reader.take(8).readBigUInt64BE();
    const endDigest = reader.take(32);
    if (end <= start || end - start > maxBatchInputs ||
        (start === 0n && (lastGlobalIndex !== 0n || !digest.equals(hash(genesisTag, context))))) {
        throw new Error("Invalid source admission range");
    }
    const checkpoints = [{ digest, lastGlobalIndex }];
    const records = [];
    for (let ordinal = start; ordinal < end; ordinal++) {
        const offset = reader.offset;
        const header = reader.take(164);
        const globalIndex = header.readBigUInt64BE(12);
        if (header.readUInt32BE() !== domainId || header.readBigUInt64BE(4) !== ordinal ||
            (ordinal !== 0n && globalIndex <= lastGlobalIndex)) {
            throw new Error("Invalid source admission sequence");
        }
        const encodedLength = header.readUInt32BE(160);
        const input = reader.take(encodedLength & 0x7fff_ffff);
        const hasDeployment = encodedLength >= 0x8000_0000;
        const kind = input[0];
        if (input.length < 33 || kind >= inputKinds.length || (kind <= 1 && input.length < 73) ||
            hasDeployment !== usesDeploymentCommitment(version, kind)) {
            throw new Error("Invalid source admission framing");
        }
        if (hasDeployment) reader.take(32);
        const encoded = bytes.subarray(offset, reader.offset);
        records.push({
            input, globalIndex, kind, hasDeployment, encoded, anchorRoot: header.subarray(96, 128),
            fee: BigInt(`0x${header.toString("hex", 128, 160)}`),
            authorizedGas: kind <= 1 ? input.readBigUInt64BE(65) : 0n,
        });
        digest = hash(linkTag, digest, encoded);
        lastGlobalIndex = globalIndex;
        checkpoints.push({ digest, lastGlobalIndex });
    }
    reader.finish();
    if (!digest.equals(endDigest)) throw new Error("Source admission digest does not match replay");
    return { context, start, end, records, checkpoints };
}

function openBatchWitness(source: Uint8Array): { outer: Reader; version: BatchVersion; metadata: Buffer } {
    if (source.byteLength > maxWitnessBytes) throw new Error("Oversized source batch witness");
    const outer = new Reader(Buffer.from(source));
    const version = startsWith(outer.bytes, batchTags[1]) ? 1 : startsWith(outer.bytes, batchTags[2]) ? 2 : undefined;
    if (version === undefined) throw new Error("Invalid batch witness tag");
    outer.take(batchTags[version].length);
    const metadata = outer.take(132);
    return { outer, version, metadata };
}

function matchesAdmissionContext(
    context: Buffer, expected: Pick<SettlementBatchCheckpoint, "chainIdentifier" | "genesisHash" | "domainId">,
): boolean {
    return context.readBigUInt64BE() === expected.chainIdentifier &&
        context.subarray(8, 40).equals(expected.genesisHash) && context.readUInt32BE(40) === expected.domainId;
}

function matchesReplayBoundary(position: { digest: Buffer; lastGlobalIndex: bigint }, expected: ReplayBoundary): boolean {
    return position.digest.equals(expected.hash.getBytes()) && position.lastGlobalIndex === expected.lastGlobalIndex;
}

function verifyAdmissionCheckpoint(admissions: ReturnType<typeof readAdmissions>, checkpoint: AdmissionPrefixCheckpoint) {
    const { start, end } = checkpoint.prefix;
    if (!matchesAdmissionContext(admissions.context, checkpoint)) {
        throw new Error("Witness context differs from the Settlement checkpoint");
    }
    if (start.ordinal < admissions.start || end.ordinal > admissions.end || end.ordinal <= start.ordinal) {
        throw new Error("Witness does not cover the authenticated replay endpoint");
    }
    const from = Number(start.ordinal - admissions.start);
    const to = Number(end.ordinal - admissions.start);
    if (!matchesReplayBoundary(admissions.checkpoints[from], start) ||
        !admissions.checkpoints[to].digest.equals(end.hash.getBytes())) {
        throw new Error("Witness endpoints or predecessor differ from the Settlement prefix");
    }
    return { from, to };
}

function admissionHead(first: ReturnType<typeof readAdmissions>["records"][number]) {
    return {
        sourceSendHash: first.input.toString("hex", 1, 33),
        consumedDeployment: first.hasDeployment ? first.encoded.subarray(-32).toString("hex") : undefined,
        acknowledgedMomentum: {
            height: first.encoded.readBigUInt64BE(48), hash: first.encoded.toString("hex", 64, 96),
        },
    };
}

/** Open the head using only an admission page and its authenticated prefix boundaries. */
export function readAdmissionWitnessHeadAtCheckpoint(source: Uint8Array, checkpoint: AdmissionPrefixCheckpoint) {
    if (source.byteLength > maxWitnessBytes) throw new Error("Oversized admission witness");
    const admissions = readAdmissions(Buffer.from(source), 2);
    const { from } = verifyAdmissionCheckpoint(admissions, checkpoint);
    return admissionHead(admissions.records[from]);
}

function readReplayDeposit(input: Buffer) {
    if (input.length < 137) throw new Error("Incomplete deposit fields in admission replay");
    const asset = input.subarray(73, 105);
    const amount = BigInt(`0x${input.toString("hex", 105, 137)}`);
    if (asset.subarray(0, 22).some((byte) => byte !== 0) || (amount === 0n && asset.some((byte) => byte !== 0))) {
        throw new Error("Invalid deposit asset in admission replay");
    }
    return amount === 0n ? undefined : { assetId: asset.toString("hex"), amount };
}

function addReplayDeposit(deposits: Map<string, bigint>, input: Buffer): void {
    const deposit = readReplayDeposit(input);
    if (deposit) {
        const { assetId, amount } = deposit;
        deposits.set(assetId, (deposits.get(assetId) ?? 0n) + amount);
    }
}

function auditReplayPages(
    before: AdmissionReplayCheckpoint, after: AdmissionReplayCheckpoint, pages: readonly Uint8Array[],
    start: ReplayBoundary, restored?: ReplayBoundary, onConsumed?: ConsumedAdmission,
) {
    const domainId = before.domainId;
    const genesisHash = Buffer.from(before.genesisHash.getBytes());
    const chainIdentifier = BigInt(before.checkpoint.chainIdentifier);
    if (after.checkpoint.chainIdentifier !== before.checkpoint.chainIdentifier || after.domainId !== domainId ||
        !genesisHash.equals(after.genesisHash.getBytes()) || after.checkpoint.height <= before.checkpoint.height) {
        throw new Error("Admission replay checkpoints differ in scope or order");
    }
    const { ordinal: earlierTip } = before.admittedTip;
    const { ordinal: end } = after.admittedTip;
    const admittedInputs = end - earlierTip;
    const globalInputs = after.nextGlobalIndex - before.nextGlobalIndex;
    if (start.ordinal > earlierTip || admittedInputs < 0n ||
        globalInputs < admittedInputs || BigInt(pages.length) > end - start.ordinal) {
        throw new Error("Admission replay does not fit the proved checkpoint interval");
    }

    const anchors = restored ? [before.admittedTip, restored] : [];
    let earlierPendingFees = 0n;
    let collectedFeeIncrease = 0n;
    let accruedFeeIncrease = 0n;
    const deposits = new Map<string, bigint>();
    let ordinal = start.ordinal;
    let cursor: { digest: Buffer; lastGlobalIndex: bigint } = {
        digest: Buffer.from(start.hash.getBytes()), lastGlobalIndex: start.lastGlobalIndex,
    };
    if (anchors.some((anchor) => anchor.ordinal === ordinal && !matchesReplayBoundary(cursor, anchor))) {
        throw new Error("Admission replay differs from a proved intermediate cursor");
    }
    for (const source of pages) {
        const { outer, version } = openBatchWitness(source);
        const admissions = readAdmissions(outer.sized(maxWitnessBytes), version);
        if (!matchesAdmissionContext(admissions.context, { chainIdentifier, genesisHash, domainId })) {
            throw new Error("Admission page uses a different replay context");
        }
        const first = admissions.checkpoints[0];
        if (admissions.start !== ordinal || admissions.end > end ||
            !first.digest.equals(cursor.digest) || first.lastGlobalIndex !== cursor.lastGlobalIndex) {
            throw new Error("Admission page does not extend the replay prefix");
        }
        const olderEnd = earlierTip < admissions.end ? earlierTip : admissions.end;
        const olderCount = olderEnd > admissions.start ? Number(olderEnd - admissions.start) : 0;
        const last = admissions.checkpoints[admissions.checkpoints.length - 1];
        if ((olderCount > 0 && admissions.records[olderCount - 1].globalIndex >= before.nextGlobalIndex) ||
            (olderCount < admissions.records.length && admissions.records[olderCount].globalIndex < before.nextGlobalIndex) ||
            last.lastGlobalIndex >= after.nextGlobalIndex) {
            throw new Error("Admission page has an input outside the proved global index window");
        }
        for (const anchor of anchors) {
            if (anchor.ordinal >= admissions.start && anchor.ordinal <= admissions.end &&
                !matchesReplayBoundary(admissions.checkpoints[Number(anchor.ordinal - admissions.start)], anchor)) {
                throw new Error("Admission replay differs from a proved intermediate cursor");
            }
        }
        if (restored) {
            for (const [offset, record] of admissions.records.entries()) {
                const { fee, input, kind } = record;
                if (offset < olderCount) earlierPendingFees += fee;
                else {
                    collectedFeeIncrease += fee;
                    if (kind <= 1) addReplayDeposit(deposits, input);
                }
                const ordinal = admissions.start + BigInt(offset);
                if (ordinal < restored.ordinal) {
                    accruedFeeIncrease += fee;
                    onConsumed?.({
                        ...record, ordinal, startPrefixHash: admissions.checkpoints[offset].digest,
                        endPrefixHash: admissions.checkpoints[offset + 1].digest,
                    });
                }
            }
        }
        ordinal = admissions.end;
        cursor = last;
    }
    if (ordinal !== end || !matchesReplayBoundary(cursor, after.admittedTip)) {
        throw new Error("Admission replay does not reach the proved tip");
    }
    return {
        window: {
            start: start.ordinal, end, admittedInputs, globalInputs,
            otherDomainInputs: globalInputs - admittedInputs, pages: pages.length,
        },
        earlierPendingFees, collectedFeeIncrease, accruedFeeIncrease, deposits,
    };
}

/** Check the selected domain's admission pages between two authenticated checkpoints on one chain. */
export function auditAdmissionCheckpointAdvance(
    before: AdmissionReplayCheckpoint, after: AdmissionReplayCheckpoint, pages: readonly Uint8Array[],
) {
    return auditReplayPages(before, after, pages, before.admittedTip).window;
}

function auditSettlementReplay(
    before: SettlementReplayCheckpoint, after: SettlementReplayCheckpoint, pages: readonly Uint8Array[],
    onConsumed?: ConsumedAdmission,
) {
    const consumedInputs = after.consumed.ordinal - before.consumed.ordinal;
    const acceptedBatches = after.nextBatchId - before.nextBatchId;
    if (acceptedBatches < 0n || consumedInputs < acceptedBatches || consumedInputs > maxBatchInputs * acceptedBatches ||
        after.sweptThrough < before.sweptThrough || after.sweptThrough > after.consumed.ordinal ||
        after.consumed.ordinal > after.admittedTip.ordinal) {
        throw new Error("Invalid Settlement consumption or sweep advance");
    }
    const { window, earlierPendingFees, collectedFeeIncrease, accruedFeeIncrease, deposits } =
        auditReplayPages(before, after, pages, before.consumed, after.consumed, onConsumed);
    if (before.collectedFees - before.accruedFees !== earlierPendingFees ||
        after.collectedFees - before.collectedFees !== collectedFeeIncrease ||
        after.accruedFees - before.accruedFees !== accruedFeeIncrease) {
        throw new Error("Settlement fee totals differ from the authenticated admission replay");
    }
    return {
        ...window, consumedInputs, acceptedBatches, sweepAdvance: after.sweptThrough - before.sweptThrough,
        collectedFeeIncrease, accruedFeeIncrease,
        depositCredits: Array.from(deposits, ([assetId, amount]) => ({ assetId, amount })),
    };
}

/** Replay from the earlier consumed cursor through the later admitted tip on an authenticated chain. */
export function auditSettlementReplayAdvance(
    before: SettlementReplayCheckpoint, after: SettlementReplayCheckpoint, pages: readonly Uint8Array[],
) {
    return auditSettlementReplay(before, after, pages);
}

function matchesReplayBatchRow(row: ReplayBatchRow, expected: SettlementReplayCheckpoint, batchId: bigint): boolean {
    return row.domainId === expected.domainId && row.batchId === batchId &&
        row.checkpoint.chainIdentifier === BigInt(expected.checkpoint.chainIdentifier) &&
        row.checkpoint.height === BigInt(expected.checkpoint.height) &&
        row.checkpoint.hash === Buffer.from(expected.checkpoint.hash.getBytes()).toString("hex");
}

function requireReplayBatchRoot(before: SettlementReplayCheckpoint, anchor: ReplayBatchAnchor | undefined): string {
    if (before.nextBatchId === 0n) {
        if (!anchor || !("initialStateRoot" in anchor) || anchor.domainId !== before.domainId ||
            anchor.checkpoint.chainIdentifier !== before.checkpoint.chainIdentifier ||
            anchor.checkpoint.height !== before.checkpoint.height ||
            !Buffer.from(anchor.checkpoint.hash.getBytes()).equals(before.checkpoint.hash.getBytes()) ||
            anchor.initialStateRoot.byteLength !== 32) {
            throw new Error("Archived bootstrap policy does not match the earlier replay checkpoint");
        }
        return Buffer.from(anchor.initialStateRoot).toString("hex");
    }
    if (!anchor || !("batchId" in anchor) || !matchesReplayBatchRow(anchor, before, before.nextBatchId - 1n) ||
        anchor.lastInputSeq !== before.consumed.lastGlobalIndex) {
        throw new Error("Archived predecessor does not match the earlier consumed cursor");
    }
    return anchor.postStateRoot;
}

/** Match newly consumed inputs to proved batch rows on the authenticated checkpoint ancestry. */
export function auditSettlementReplayBatches(
    before: SettlementReplayCheckpoint, after: SettlementReplayCheckpoint, pages: readonly Uint8Array[],
    rows: readonly ReplayBatchWithAssetFlow[], inputRoot: CalculateReplayInputRoot,
    anchor?: ReplayBatchAnchor,
) {
    if (BigInt(rows.length) !== after.nextBatchId - before.nextBatchId) {
        throw new Error("Archived batch rows do not cover the advanced batch IDs");
    }
    let expectedRoot = rows.length > 0 ? requireReplayBatchRoot(before, anchor) : undefined;
    for (const [index, row] of rows.entries()) {
        if (!matchesReplayBatchRow(row, after, before.nextBatchId + BigInt(index))) {
            throw new Error("Archived batch row differs from the later checkpoint or batch ID");
        }
        if (row.preStateRoot !== expectedRoot) {
            throw new Error("Archived batch row breaks L2 root continuity");
        }
        expectedRoot = row.postStateRoot;
    }
    let batch = 0;
    let inputs: ConsumedReplayInput[] = [];
    const batchInputs: ValidityReplayClaimInputs[] = [];
    const withdrawals = new Map<string, bigint>();
    const replay = auditSettlementReplay(before, after, pages, (record) => {
        const row = rows[batch];
        const { globalIndex } = record;
        if (!row || (inputs.length === 0 && globalIndex !== row.firstInputSeq) ||
            globalIndex > row.lastInputSeq || BigInt(inputs.length) === maxBatchInputs) {
            throw new Error("Archived batch input bounds differ from the admission replay");
        }
        inputs.push(record);
        if (globalIndex === row.lastInputSeq) {
            if (Buffer.from(inputRoot(inputs.map(({ input }) => input)).getBytes()).toString("hex") !== row.inputRoot) {
                throw new Error("Archived batch input root differs from the admission replay");
            }
            const first = inputs[0];
            const deposits = new Map<string, bigint>();
            for (const { kind, input } of inputs) {
                if (kind <= 1) addReplayDeposit(deposits, input);
            }
            for (const { assetId, amount } of readSettlementWithdrawalDebits(row.assetFlowSummary, deposits)) {
                withdrawals.set(assetId, (withdrawals.get(assetId) ?? 0n) + amount);
            }
            batchInputs.push({
                chainIdentifier: BigInt(after.checkpoint.chainIdentifier), genesisHash: Buffer.from(after.genesisHash.getBytes()),
                domainId: row.domainId, batchId: row.batchId, firstInputSeq: row.firstInputSeq, lastInputSeq: row.lastInputSeq,
                start: { ordinal: first.ordinal, hash: first.startPrefixHash },
                end: { ordinal: record.ordinal + 1n, hash: record.endPrefixHash },
                inputRoot: row.inputRoot, preStateRoot: row.preStateRoot, postStateRoot: row.postStateRoot,
                totalBatchFees: inputs.reduce((total, input) => total + input.fee, 0n),
                totalBatchGas: inputs.reduce((total, input) => total + input.authorizedGas, 0n),
                depositCredits: Array.from(deposits, ([assetId, amount]) => ({ assetId, amount })),
            });
            inputs = [];
            batch++;
        }
    });
    if (batch !== rows.length || inputs.length !== 0) {
        throw new Error("Archived batch rows do not end at the proved consumed cursor");
    }
    return { ...replay, batchInputs, withdrawalDebits: Array.from(withdrawals, ([assetId, amount]) => ({ assetId, amount })) };
}

function matchesReplayAsset(total: ReplayAssetScope, expected: SettlementReplayCheckpoint, assetId: string): boolean {
    return total.domainId === expected.domainId && Buffer.from(total.assetId.getBytes()).toString("hex") === assetId &&
        total.checkpoint.chainIdentifier === expected.checkpoint.chainIdentifier &&
        total.checkpoint.height === expected.checkpoint.height &&
        Buffer.from(total.checkpoint.hash.getBytes()).equals(expected.checkpoint.hash.getBytes());
}

/** Reconcile the replay's new deposit credits with point proofs at both authenticated checkpoints. */
export async function auditSettlementReplayDeposits(
    before: SettlementReplayCheckpoint, after: SettlementReplayCheckpoint, pages: readonly Uint8Array[],
    readers: { readonly before: ReadReplayDeposit; readonly after: ReadReplayDeposit },
) {
    const replay = auditSettlementReplayAdvance(before, after, pages);
    const { domainId } = before;
    const deposits = [];
    for (const { assetId, amount } of replay.depositCredits) {
        const [opening, closing] = await Promise.all([readers.before(domainId, assetId), readers.after(domainId, assetId)]);
        if (!matchesReplayAsset(opening, before, assetId) || !matchesReplayAsset(closing, after, assetId)) {
            throw new Error("Deposit total differs from the authenticated replay checkpoint or asset");
        }
        if (closing.cumulativeDeposited - opening.cumulativeDeposited !== amount) {
            throw new Error("Cumulative deposit change differs from the authenticated admission replay");
        }
        deposits.push({ assetId, amount, before: opening.cumulativeDeposited, after: closing.cumulativeDeposited });
    }
    return { ...replay, deposits };
}

/** Reconcile proved custody counters where verified batch acceptance is the only source of new reserves. */
export async function auditValidityOnlyReplayCustody(
    before: SettlementReplayCheckpoint, after: SettlementReplayCheckpoint, pages: readonly Uint8Array[],
    history: { readonly rows: readonly ReplayBatchWithAssetFlow[]; readonly inputRoot: CalculateReplayInputRoot;
        readonly anchor?: ReplayBatchAnchor },
    readers: { readonly before: ReadReplayCustody; readonly after: ReadReplayCustody },
    additionalAssets: readonly string[] = [],
) {
    const replay = auditSettlementReplayBatches(before, after, pages, history.rows, history.inputRoot, history.anchor);
    const deposits = new Map(replay.depositCredits.map(({ assetId, amount }) => [assetId, amount]));
    const withdrawals = new Map(replay.withdrawalDebits.map(({ assetId, amount }) => [assetId, amount]));
    const assets = new Set([...deposits.keys(), ...withdrawals.keys(), ...additionalAssets]);
    if ([...assets].some((asset) => !isSettlementAssetId(asset))) throw new Error("Invalid Settlement custody asset");

    const custody = [];
    for (const assetId of assets) {
        const [opening, closing] = await Promise.all([readers.before(before.domainId, assetId), readers.after(after.domainId, assetId)]);
        if (!matchesReplayAsset(opening, before, assetId) || !matchesReplayAsset(closing, after, assetId)) {
            throw new Error("Custody counters differ from the authenticated replay checkpoint or asset");
        }
        for (const row of [opening, closing]) {
            if (row.pendingWithdrawalReserve < 0n || row.totalReleased < 0n ||
                row.pendingWithdrawalReserve + row.totalReleased > row.totalDeposited) {
                throw new Error("Invalid Settlement custody conservation counters");
            }
        }
        const deposited = deposits.get(assetId) ?? 0n;
        const withdrawalDebits = withdrawals.get(assetId) ?? 0n;
        const released = closing.totalReleased - opening.totalReleased;
        const reserveChange = closing.pendingWithdrawalReserve - opening.pendingWithdrawalReserve;
        if (closing.totalDeposited - opening.totalDeposited !== deposited) {
            throw new Error("Custody deposit change differs from the authenticated admission replay");
        }
        if (released < 0n || reserveChange + released !== withdrawalDebits) {
            throw new Error("Custody reserve and release changes differ from the archived withdrawal debits");
        }
        custody.push({ assetId, deposited, withdrawalDebits, released, reserveChange });
    }
    return { ...replay, custody };
}

function readSparseWitness(reader: Reader, maxPaths: number) {
    const root = reader.take(32);
    const count = reader.take(2).readUInt16BE();
    if (count > maxPaths) throw new Error("Too many sparse witness paths");
    for (let index = 0; index < count; index++) {
        reader.take(32);
        const present = reader.take(1)[0];
        if (present > 1) throw new Error("Invalid sparse witness value flag");
        if (present === 1) reader.sized(maxStateValueBytes);
    }
    const slots = reader.take(4).readUInt32BE();
    if ((count === 0) !== (slots === 0) || slots > count * 256) throw new Error("Invalid sparse witness slots");
    const bitmap = reader.take(Math.ceil(slots / 8));
    if (slots % 8 !== 0 && (bitmap.at(-1)! & (0xff >> (slots % 8))) !== 0) {
        throw new Error("Invalid sparse witness bitmap padding");
    }
    let siblings = 0;
    for (const byte of bitmap) siblings += byte.toString(2).replaceAll("0", "").length;
    reader.take(siblings * 32);
    return { root, count };
}

function daRecordSize(record: DaRecord): number {
    let size = 20 + record.inputData.length + record.executionResult.length;
    for (const row of record.witnesses) size += 40 + (row.value?.length ?? 0) + row.proof.length;
    if (record.deployChunkData !== null) size += 4 + record.deployChunkData.length;
    return size;
}

function selectRange(
    source: Uint8Array, range: BatchWitnessRange, decodeDaBundle: DecodeDaBundle, checkpoint?: SettlementBatchCheckpoint,
    maxOutputBytes?: number, allowShortening = checkpoint === undefined, plannedInputs?: readonly BudgetInput[],
) {
    const { outer, version, metadata } = openBatchWitness(source);
    const batchId = range.batchId ?? metadata.readBigUInt64BE();
    if (typeof batchId !== "bigint" || batchId < 0n || batchId > 0xffff_ffff_ffff_ffffn) {
        throw new RangeError("Invalid batch ID");
    }
    const admissions = readAdmissions(outer.sized(maxWitnessBytes), version);
    if (range.start < admissions.start || range.end > admissions.end || range.end <= range.start) {
        throw new Error("Requested range is outside the source witness");
    }
    const from = Number(range.start - admissions.start);
    let to = Number(range.end - admissions.start);
    const start = admissions.checkpoints[from];
    const expectedPreStateRoot = checkpoint && Buffer.from(checkpoint.preStateRoot);
    if (checkpoint) {
        const { prefix } = checkpoint;
        if (prefix.start.ordinal !== range.start || prefix.end.ordinal < range.end) {
            throw new Error("Witness does not cover the authenticated replay endpoint");
        }
        const { to: replayEnd } = verifyAdmissionCheckpoint(admissions, checkpoint);
        if (plannedInputs !== undefined && (plannedInputs.length !== replayEnd - from ||
            plannedInputs.some((input, index) => {
                const record = admissions.records[from + index];
                return input.ordinal !== range.start + BigInt(index) ||
                    input.kind !== inputKinds[record.kind] || input.authorizedGas !== record.authorizedGas;
            }))) {
            throw new Error("Planning gas or kind differs from the authenticated admission window");
        }
    }
    const selectedVersion = range.version ?? version;
    if ((selectedVersion !== 1 && selectedVersion !== 2) || admissions.records.slice(from, to).some(
        (record) => record.hasDeployment !== usesDeploymentCommitment(selectedVersion, record.kind),
    )) throw new Error("Requested version requires different admission framing");

    const bundle = outer.sized(maxWitnessBytes);
    const daRecords = decodeDaBundle(bundle);
    if (daRecords.length !== admissions.records.length) throw new Error("DA and admission counts differ");
    const da = new Reader(bundle);
    const stateRoots = [metadata.subarray(8, 40)];
    const records = daRecords.map((record, index) => {
        const admission = admissions.records[index];
        const result = Buffer.from(record.executionResult);
        const daBytes = da.take(daRecordSize(record));
        if (record.globalInputIndex !== admission.globalIndex || !admission.input.equals(record.inputData) ||
            result.length < 74 || result.readUInt16BE() !== 1 || result.readBigUInt64BE(2) !== admission.globalIndex ||
            !result.subarray(10, 42).equals(stateRoots[index])) {
            throw new Error("DA record differs from admission or state chain");
        }
        const transitionOffset = outer.offset;
        outer.sized(maxCodeBytes);
        const state = readSparseWitness(outer, 0xffff);
        if (!state.root.equals(stateRoots[index]) || state.count !== record.witnesses.length) {
            throw new Error("Transition witness differs from DA pre-state");
        }
        const capFlag = outer.take(1)[0];
        if (capFlag > 1) throw new Error("Invalid withdrawal cap witness flag");
        if (capFlag === 1) {
            const caps = readSparseWitness(outer, maxAssetFootprint);
            if (caps.count === 0 || !caps.root.equals(admission.anchorRoot)) {
                throw new Error("Withdrawal cap witness differs from the admitted StateRoot");
            }
        }
        stateRoots.push(result.subarray(42, 74));
        const transition = outer.bytes.subarray(transitionOffset, outer.offset);
        const inputWitnessBytes = admission.encoded.length + daBytes.length + transition.length;
        return { daBytes, transition, inputWitnessBytes, executionResult: result };
    });
    da.finish();
    outer.finish();
    if (expectedPreStateRoot && !stateRoots[from].equals(expectedPreStateRoot)) {
        throw new Error("Witness pre-state root differs from the accepted Settlement L2 root");
    }

    const fixedWitnessBytes = batchTags[selectedVersion].length + metadata.length + 2 * 4
        + admissionTag.length + admissions.context.length + 3 * 8 + 2 * 32;
    let outputBytes = fixedWitnessBytes;
    for (let i = from; i < to; i++) {
        const next = outputBytes + records[i].inputWitnessBytes;
        if (maxOutputBytes !== undefined && next > maxOutputBytes) {
            if (!allowShortening) throw new RangeError("Selected checkpoint range exceeds the batch witness byte limit");
            if (i === from) throw new FirstInputWitnessTooLarge(next);
            to = i;
            break;
        }
        outputBytes = next;
    }
    return {
        admissions, batchId, metadata, records, stateRoots, selectedVersion,
        start, from, to, endOrdinal: admissions.start + BigInt(to), outputBytes, fixedWitnessBytes,
    };
}

function prepareRange(
    source: Uint8Array, range: BatchWitnessRange, decodeDaBundle: DecodeDaBundle, checkpoint?: SettlementBatchCheckpoint,
    maxOutputBytes?: number,
) {
    const { admissions, batchId, metadata, records, stateRoots, selectedVersion, start, from, to, endOrdinal, outputBytes } =
        selectRange(source, range, decodeDaBundle, checkpoint, maxOutputBytes);
    const end = admissions.checkpoints[to];
    const selectedRecords = admissions.records.slice(from, to);
    const selectedAdmissions = Buffer.concat([
        admissionTag, admissions.context, u64(range.start), start.digest, u64(start.lastGlobalIndex),
        u64(endOrdinal), end.digest, ...selectedRecords.map((record) => record.encoded),
    ]);
    const selected = records.slice(from, to);
    const selectedBundle = Buffer.concat(selected.map((record) => record.daBytes));
    const witness = Buffer.concat([
        batchTags[selectedVersion], u64(batchId), stateRoots[from], metadata.subarray(40),
        sized(selectedAdmissions), sized(selectedBundle), ...selected.map((record) => record.transition),
    ]);
    if (witness.length !== outputBytes) throw new Error("Encoded witness size differs from the measured range");
    return {
        witness, version: selectedVersion, batchId, start: range.start, end: endOrdinal,
        firstInputSeq: selectedRecords[0].globalIndex, lastInputSeq: end.lastGlobalIndex,
        totalBatchFees: selectedRecords.reduce((total, record) => total + record.fee, 0n),
        totalBatchGas: selectedRecords.reduce((total, record) => total + record.authorizedGas, 0n),
        startPrefixHash: start.digest, endPrefixHash: end.digest,
        preStateRoot: stateRoots[from], postStateRoot: stateRoots[to], daHash: hash(selectedBundle),
    };
}

/** Slice a retained replay witness. The guest still verifies state proofs and executes the selected inputs. */
export function prepareBatchWitnessRange(source: Uint8Array, range: BatchWitnessRange, decodeDaBundle: DecodeDaBundle) {
    return prepareRange(source, range, decodeDaBundle);
}

export function requireWitnessByteLimit(maxOutputBytes: number): void {
    if (!Number.isSafeInteger(maxOutputBytes) || maxOutputBytes < 1 || maxOutputBytes > maxWitnessBytes) {
        throw new RangeError("Invalid batch witness byte limit");
    }
}

/** Cut an already selected candidate range to the largest prefix that fits the byte limit. */
export function prepareBatchWitnessPrefixWithinBytes(
    source: Uint8Array, range: BatchWitnessRange, maxOutputBytes: number, decodeDaBundle: DecodeDaBundle,
) {
    requireWitnessByteLimit(maxOutputBytes);
    return prepareRange(source, range, decodeDaBundle, undefined, maxOutputBytes);
}

/** Measure a candidate prefix using the same framing and byte limit as exact encoding. */
export function measureBatchWitnessPrefixWithinBytes(
    source: Uint8Array, range: BatchWitnessRange, maxOutputBytes: number, decodeDaBundle: DecodeDaBundle,
) {
    requireWitnessByteLimit(maxOutputBytes);
    const { endOrdinal, outputBytes } = selectRange(source, range, decodeDaBundle, undefined, maxOutputBytes);
    return { start: range.start, end: endOrdinal, witnessBytes: outputBytes };
}

function rangeAtCheckpoint(checkpoint: SettlementBatchCheckpoint, version: BatchVersion): BatchWitnessRange {
    const { nextBatchId, start, end } = checkpoint.prefix;
    return { start: start.ordinal, end: end.ordinal, batchId: nextBatchId, version };
}

/** Check how much of the witness limit each input needs when placed in its own batch. */
export function auditBatchWitnessBytesAtCheckpoint(
    source: Uint8Array, checkpoint: SettlementBatchCheckpoint, maxBytes: number, decodeDaBundle: DecodeDaBundle,
    version: BatchVersion = 2, plannedInputs?: readonly BudgetInput[],
) {
    return auditBatchWitnessReplayAtCheckpoint(source, checkpoint, maxBytes, decodeDaBundle, version, plannedInputs).bytes;
}

/** Include the replay boundary needed to continue sizing on the next page. */
export function auditBatchWitnessReplayAtCheckpoint(
    source: Uint8Array, checkpoint: SettlementBatchCheckpoint, maxBytes: number, decodeDaBundle: DecodeDaBundle,
    version: BatchVersion = 2, plannedInputs?: readonly BudgetInput[], observeInput?: ObserveWitnessReplayInput,
) {
    requireWitnessByteLimit(maxBytes);
    const range = rangeAtCheckpoint(checkpoint, version);
    const { admissions, records, stateRoots, from, to, endOrdinal, fixedWitnessBytes } =
        selectRange(source, range, decodeDaBundle, checkpoint, undefined, false, plannedInputs);
    const inputs = records.slice(from, to).map(({ inputWitnessBytes, executionResult }, offset) => {
        const ordinal = range.start + BigInt(offset);
        if (observeInput !== undefined) {
            const { input, kind } = admissions.records[from + offset];
            const deposit = kind <= 1 ? readReplayDeposit(input) : undefined;
            observeInput({ ordinal, depositAssetId: deposit?.assetId, executionResult });
        }
        return { ordinal, requiredBytes: fixedWitnessBytes + inputWitnessBytes };
    });
    const limitingInput = inputs.reduce((largest, input) => input.requiredBytes > largest.requiredBytes ? input : largest);
    const firstBlocked = inputs.find(({ requiredBytes }) => requiredBytes > maxBytes);
    return {
        bytes: {
            start: range.start, end: endOrdinal, maxBytes, fits: firstBlocked === undefined, limitingInput, inputs,
            ...(firstBlocked === undefined ? {} : { firstBlocked }),
        },
        head: admissionHead(admissions.records[from]),
        postStateRoot: stateRoots[to], lastGlobalIndex: admissions.checkpoints[to].lastGlobalIndex,
    };
}

/** Verify the replay window, then measure the largest candidate prefix that fits. */
export function measureBatchWitnessPrefixAtCheckpoint(
    source: Uint8Array, checkpoint: SettlementBatchCheckpoint, candidateEnd: bigint,
    maxOutputBytes: number, decodeDaBundle: DecodeDaBundle, plannedInputs?: readonly BudgetInput[],
) {
    requireWitnessByteLimit(maxOutputBytes);
    const range = { ...rangeAtCheckpoint(checkpoint, 2), end: candidateEnd };
    const { endOrdinal, outputBytes } = selectRange(source, range, decodeDaBundle, checkpoint, maxOutputBytes, true, plannedInputs);
    return { end: endOrdinal, witnessBytes: outputBytes };
}

/** Check the exact authenticated range and measure its witness without encoding it. */
export function measureBatchWitnessAtCheckpoint(
    source: Uint8Array, checkpoint: SettlementBatchCheckpoint, decodeDaBundle: DecodeDaBundle, version: BatchVersion = 2,
    maxOutputBytes?: number,
) {
    if (maxOutputBytes !== undefined) requireWitnessByteLimit(maxOutputBytes);
    const range = rangeAtCheckpoint(checkpoint, version);
    const { endOrdinal, outputBytes } = selectRange(source, range, decodeDaBundle, checkpoint, maxOutputBytes);
    return { start: range.start, end: endOrdinal, witnessBytes: outputBytes };
}

/** Prepare the selected range and use the next batch ID from the authenticated prefix. */
export function prepareBatchWitnessAtCheckpoint(
    source: Uint8Array, checkpoint: SettlementBatchCheckpoint, decodeDaBundle: DecodeDaBundle, version: BatchVersion = 2,
    maxOutputBytes?: number,
) {
    if (maxOutputBytes !== undefined) requireWitnessByteLimit(maxOutputBytes);
    return prepareRange(source, rangeAtCheckpoint(checkpoint, version), decodeDaBundle, checkpoint, maxOutputBytes);
}
