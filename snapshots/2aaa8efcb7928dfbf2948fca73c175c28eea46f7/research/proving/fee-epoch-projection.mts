import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { computeV1StateProjectionRoot, decodeProjectedPillarName } from "./election-state-projection.mts";
import type { StateProjectionLimits, StateProjectionRow } from "./election-state-projection.mts";
import { foldV1MomentumPatch, type MomentumPatch } from "./momentum-state-patch.mts";
import {
    estimateS3FeeEpochTimings, evaluateProvingFeeCoverage, feeEpochMaturityHeight, quoteProvingFee, splitSettlementFeeBucket,
} from "./proving-fees.mts";
import { isReleaseSporkEnforcedAt } from "./release-spork-boundary.mts";
import { decodeSettlementProposerSchedule, settlementProposerScheduleKey } from "./settlement-proposer-schedule.mts";

const settlementStorage = Buffer.from("0301b3b6e5adcb4d0cad7fcef33598c6318c6318c004", "hex");
const pillarRegistrations = Buffer.from("0301b3b6e5adcb4c127ffd198c6318c6318c6318c60401", "hex");
const feeCountersKey = Buffer.concat([settlementStorage, Buffer.of(0x1b)]);
const lastUpdateKey = Buffer.concat([settlementStorage, Buffer.of(0x81)]);
const burnSelector = createHash("sha3-256").update("Burn()", "ascii").digest().subarray(0, 4);
const settlementZnnSend = {
    blockType: 4,
    address: "z1qxemdeddedxsettlementxxxxxxxxxxqtmqrx9",
    tokenStandard: "zts1znnxxxxxxxxxxxxx9z4ulx",
} as const;
const wordBytes = 32;
const maxU64 = (1n << 64n) - 1n;
const pillarFeeTag = 0x19;
const feeEpochTag = 0x1a;
const draftSubmitterFeeTag = 0x27;
const draftRewardPolicyTag = 0x29;
const draftRewardPolicyKey = Buffer.concat([settlementStorage, Buffer.of(draftRewardPolicyTag)]);

interface FeeEpochCheckpoint {
    readonly chainIdentifier: number;
    readonly height: number;
    readonly hash: string;
    readonly version: number;
    readonly stateRoot: string;
}

interface S3RewardInstallationRelease {
    readonly chainIdentifier: number;
    readonly sporkId: string;
    readonly value: Uint8Array;
    readonly proposerSchedule: {
        readonly epochLength: bigint;
        readonly timeout: bigint;
        readonly permissionlessTimeout: bigint;
    };
}

function activeS3RewardPolicy(value: Buffer | null, height: bigint) {
    if (value === null) return null;
    if (value.length !== 29 || value[0] !== 1) throw new Error("Invalid draft S3 reward policy version or length");
    const activationHeight = value.readBigUInt64BE(1);
    const maxSenderBuckets = value.readUInt32BE(9);
    const feeEpochMomentums = value.readBigUInt64BE(13);
    const updateMinMomentums = value.readBigUInt64BE(21);
    if (activationHeight === 0n || maxSenderBuckets === 0 || feeEpochMomentums === 0n || updateMinMomentums === 0n) {
        throw new Error("Invalid draft S3 reward policy parameters");
    }
    return height < activationHeight ? null : { maxSenderBuckets, feeEpochMomentums, updateMinMomentums };
}

/** Resolve the draft rule through a Settlement proof reader pinned by the caller. */
export async function readActiveS3RewardPolicy(
    height: bigint, read: (key: Uint8Array) => Promise<Buffer | null>,
) {
    return activeS3RewardPolicy(await read(Buffer.of(draftRewardPolicyTag)), height);
}

function projectedS3RewardPolicy(rows: readonly StateProjectionRow[], height: number) {
    const row = rows.find(({ key }) => key.equals(draftRewardPolicyKey));
    return activeS3RewardPolicy(row?.value ?? null, BigInt(height));
}

function word(value: Buffer, offset: number): bigint {
    return BigInt(`0x${value.toString("hex", offset, offset + wordBytes)}`);
}

function encodeWord(value: bigint): Buffer {
    return Buffer.from(BigInt.asUintN(wordBytes * 8, value).toString(16).padStart(wordBytes * 2, "0"), "hex");
}

function hasPrefix(key: Buffer, prefix: Buffer): boolean {
    return key.subarray(0, prefix.length).equals(prefix);
}

function settlementRows(rows: readonly StateProjectionRow[]): StateProjectionRow[] {
    return rows.filter(({ key }) => hasPrefix(key, settlementStorage))
        .map(({ key, value }) => ({ key: key.subarray(settlementStorage.length), value }));
}

function rewardDepositKey(address: Uint8Array): Buffer {
    return Buffer.concat([settlementStorage, Buffer.of(0x80), address]);
}

function readRewardDeposit(value: Buffer | undefined): Buffer {
    const deposit = value ?? Buffer.alloc(2 * wordBytes);
    if (deposit.length !== 2 * wordBytes) throw new Error("Invalid projected reward deposit");
    return deposit;
}

function readFeeCounters(value: Buffer | undefined): Buffer {
    const counters = value ?? Buffer.alloc(4 * wordBytes);
    if (counters.length !== 4 * wordBytes) throw new Error("Invalid projected fee counters");
    return counters;
}

function feeGuardHolds(collected: bigint, burned: bigint, credited: bigint, rewards: bigint): boolean {
    return burned + credited <= collected && rewards <= credited;
}

function readProjectedFeeEpoch({ key, value }: StateProjectionRow) {
    if (key.length !== 9 || value.length !== wordBytes) throw new Error("Invalid projected fee epoch row");
    return { epoch: key.readBigUInt64BE(1), finalityHeight: word(value, 0) };
}

function readProjectedPillarFee({ key, value }: StateProjectionRow) {
    const name = decodeProjectedPillarName(value, 2);
    if (!matchesPillarName(name, key.subarray(9))) throw new Error("Invalid projected pending fee key");
    return { name, amount: word(value, wordBytes) };
}

function readProjectedSenderFee({ key, value }: StateProjectionRow) {
    const sender = key.subarray(9);
    if (sender.length !== 20 || !sender.some(Boolean) || value.length !== wordBytes) {
        throw new Error("Invalid projected S3 pending fee row");
    }
    return { sender, amount: word(value, 0) };
}

function readProjectedLastUpdateHeight(rows: readonly StateProjectionRow[]) {
    const value = rows.find(({ key }) => key.equals(lastUpdateKey))?.value ?? Buffer.alloc(wordBytes);
    if (value.length !== wordBytes || value.subarray(0, 24).some(Boolean)) {
        throw new Error("Invalid projected Settlement update height");
    }
    return value.readBigUInt64BE(24);
}

function matchesPillarName(name: string, digest: Buffer): boolean {
    return createHash("sha3-256").update(name, "ascii").digest().equals(digest);
}

/** Stage the native pillar bucket or the opt-in S3 sender bucket against proved rows. */
export async function planBatchFeeAccrual(
    { beneficiary, height, amount, feeEpochMomentums }: {
        readonly beneficiary: { readonly pillarName: string } | { readonly submitter: Uint8Array };
        readonly height: bigint; readonly amount: bigint; readonly feeEpochMomentums: bigint;
    },
    read: (key: Uint8Array) => Promise<Buffer | null>,
) {
    if (typeof feeEpochMomentums !== "bigint" || feeEpochMomentums < 1n || feeEpochMomentums > maxU64 ||
        height < 1n || height > maxU64 || amount < 0n || amount >= (1n << 256n)) {
        throw new RangeError("Invalid Settlement batch fee accrual parameters");
    }
    const epoch = Buffer.alloc(8);
    epoch.writeBigUInt64BE(height / feeEpochMomentums);
    const isPillar = "pillarName" in beneficiary;
    const pendingTag = isPillar ? pillarFeeTag : draftSubmitterFeeTag;
    const recipient = isPillar ? Buffer.from(beneficiary.pillarName, "ascii") : Buffer.from(beneficiary.submitter);
    if (isPillar && (recipient.length < 1 || recipient.length > 40 || /[^\x20-\x7e]/.test(beneficiary.pillarName))) {
        throw new Error("Invalid Settlement batch fee pillar name");
    }
    if (!isPillar && (recipient.length !== 20 || !recipient.some(Boolean))) {
        throw new Error("Invalid S3 reward address");
    }
    const suffix = isPillar ? createHash("sha3-256").update(recipient).digest() : recipient;
    const pendingKey = Buffer.concat([Buffer.of(pendingTag), epoch, suffix]);
    const queueKey = Buffer.concat([Buffer.of(0x1a), epoch]);
    const [pending, queued] = await Promise.all([amount > 0n ? read(pendingKey) : null, read(queueKey)]);
    if (queued !== null && (queued.length !== wordBytes || word(queued, 0) > maxU64)) {
        throw new Error("Invalid Settlement fee epoch row");
    }
    const existingHeight = queued === null ? 0n : word(queued, 0);
    const finalityHeight = existingHeight > height ? existingHeight : height;
    const updates = [{
        key: Buffer.concat([settlementStorage, queueKey]), expected: queued, replacement: encodeWord(finalityHeight),
    }];
    if (amount === 0n) return updates;

    if (pending !== null && isPillar && decodeProjectedPillarName(pending, 2) !== beneficiary.pillarName) {
        throw new Error("Pending Settlement fees belong to a different pillar");
    }
    if (pending !== null && !isPillar && pending.length !== wordBytes) throw new Error("Invalid S3 pending fee amount");
    const next = amount + (pending === null ? 0n : word(pending, isPillar ? wordBytes : 0));
    if (next >= (1n << 256n)) throw new RangeError("Pending Settlement fees exceed uint256");
    let replacement = encodeWord(next);
    if (isPillar) {
        const padded = Buffer.alloc(Math.ceil(recipient.length / wordBytes) * wordBytes);
        recipient.copy(padded);
        replacement = Buffer.concat([encodeWord(64n), replacement, encodeWord(BigInt(recipient.length)), padded]);
    }
    updates.push({
        key: Buffer.concat([settlementStorage, pendingKey]),
        expected: pending,
        replacement,
    });
    return updates;
}

/** Evaluate the exact fee accrual staged for a permissionless batch by the acceptance planner. */
export function evaluateS3BatchFeeAccrual(
    updates: Awaited<ReturnType<typeof planBatchFeeAccrual>>,
    { submitter, height, feeEpochMomentums, amount, uncoveredCost }: {
        readonly submitter: Uint8Array; readonly height: bigint; readonly feeEpochMomentums: bigint;
        readonly amount: bigint; readonly uncoveredCost: bigint;
    },
) {
    const epoch = height / feeEpochMomentums;
    if (amount === 0n) return { epoch, pendingFeesBefore: null, ...evaluateProvingFeeCoverage(0n, 0n, uncoveredCost) };
    const epochBytes = Buffer.alloc(8);
    epochBytes.writeBigUInt64BE(epoch);
    const key = Buffer.concat([settlementStorage, Buffer.of(draftSubmitterFeeTag), epochBytes, submitter]);
    const update = updates.find((row) => row.key.equals(key));
    if (!update || update.replacement.length !== wordBytes ||
        (update.expected !== null && update.expected.length !== wordBytes)) {
        throw new Error("Missing exact S3 sender fee accrual");
    }
    const pendingFeesBefore = update.expected === null ? 0n : word(update.expected, 0);
    if (word(update.replacement, 0) - pendingFeesBefore !== amount) {
        throw new Error("S3 fee accrual differs from the verified batch fees");
    }
    return { epoch, pendingFeesBefore, ...evaluateProvingFeeCoverage(pendingFeesBefore, amount, uncoveredCost) };
}

function relayPaused({ key, value }: StateProjectionRow): boolean {
    if (key[0] !== 0x12 && key[0] !== 0x13) return false;
    if (key.length !== (key[0] === 0x12 ? 1 : 5) || value.length !== 2 * wordBytes ||
            word(value, 0) > 1n || word(value, wordBytes) > 1n) throw new Error("Invalid projected relay pause row");
    return word(value, wordBytes) === 1n;
}

function requireFeeProjection(
    checkpoint: FeeEpochCheckpoint, rows: readonly StateProjectionRow[], limits: StateProjectionLimits,
) {
    const { chainIdentifier, height, hash, version, stateRoot } = checkpoint;
    if (version !== 3 || !Number.isSafeInteger(height) || height < 1 || !Number.isSafeInteger(chainIdentifier) ||
            chainIdentifier < 1 || !/^[0-9a-f]{64}$/.test(hash) || !/^[0-9a-f]{64}$/.test(stateRoot) ||
            stateRoot === "0".repeat(64)) throw new Error("Expected an authenticated V1 fee checkpoint");
    if (computeV1StateProjectionRoot(rows, limits).toString("hex") !== stateRoot) {
        throw new Error("Fee projection differs from the authenticated StateRoot");
    }
    return { chainIdentifier, height, hash };
}

function requireS3ProposerTimings(
    rows: readonly StateProjectionRow[], height: number, expected: S3RewardInstallationRelease["proposerSchedule"],
) {
    const scheduleKey = settlementProposerScheduleKey();
    const raw = rows.find(({ key }) => key.equals(scheduleKey))?.value ?? null;
    const schedule = decodeSettlementProposerSchedule(raw, BigInt(height));
    if (schedule.permissionlessTimeout === undefined || schedule.permissionlessTimeout !== expected.permissionlessTimeout ||
        schedule.epochLength !== expected.epochLength || schedule.timeout !== expected.timeout) {
        throw new Error("Installed proposer timings differ from the selected S3 release");
    }
}

function s3StorageRows(rows: readonly StateProjectionRow[]) {
    return settlementRows(rows).filter(({ key }) =>
        key[0] === draftSubmitterFeeTag || key[0] === 0x28 || key[0] === draftRewardPolicyTag);
}

/** Check a policy install between authenticated adjacent V1 headers, with an optional committed patch. */
export function verifyDraftS3RewardPolicyInstallation(
    before: FeeEpochCheckpoint, after: FeeEpochCheckpoint & { readonly changesHash?: Uint8Array }, verifiedParentHash: string,
    release: S3RewardInstallationRelease, rows: readonly StateProjectionRow[], limits: StateProjectionLimits,
    patch?: MomentumPatch,
) {
    const parent = requireFeeProjection(before, rows, limits);
    if (parent.height < 2 || parent.chainIdentifier !== release.chainIdentifier ||
        after.chainIdentifier !== parent.chainIdentifier || after.height !== parent.height + 1 || verifiedParentHash !== parent.hash) {
        throw new Error("S3 policy installation requires adjacent checkpoints on the selected chain");
    }
    if (!/^[0-9a-f]{64}$/.test(release.sporkId) || release.sporkId === "0".repeat(64)) {
        throw new Error("Invalid release spork ID for S3 policy installation");
    }
    if (!isReleaseSporkEnforcedAt(rows, Buffer.from(release.sporkId, "hex"), BigInt(parent.height))) {
        throw new Error("The selected S3 release spork is not enforced at the installation boundary");
    }
    requireS3ProposerTimings(rows, parent.height, release.proposerSchedule);
    const value = Buffer.from(release.value);
    if (activeS3RewardPolicy(value, BigInt(after.height)) === null || value.readBigUInt64BE(1) !== BigInt(after.height)) {
        throw new Error("S3 policy activation must equal its first committed height");
    }
    if (s3StorageRows(rows).length !== 0) throw new Error("The draft S3 storage namespace is already occupied");

    const row = { key: Buffer.from(draftRewardPolicyKey), value };
    if (patch === undefined) {
        requireFeeProjection(after, [...rows, row], limits);
        return row;
    }
    if (after.changesHash?.length !== 32) throw new Error("S3 policy installation requires an authenticated ChangesHash");
    const childRows = foldV1MomentumPatch(rows, after.changesHash, patch);
    requireFeeProjection(after, childRows, limits);
    // The native installation checks the working storage at the parent frontier height.
    requireS3ProposerTimings(childRows, parent.height, release.proposerSchedule);
    const installed = s3StorageRows(childRows);
    if (installed.length !== 1 || installed[0].key.length !== 1 || installed[0].key[0] !== draftRewardPolicyTag ||
        !installed[0].value.equals(value)) {
        throw new Error("Committed momentum patch differs from the required S3 policy installation");
    }
    return row;
}

/** Forecast one Settlement fee update using the complete projection at a caller-authenticated V1 momentum. */
export function forecastFeeEpochAtCheckpoint(
    checkpoint: FeeEpochCheckpoint, rows: readonly StateProjectionRow[], limits: StateProjectionLimits,
    feeEpochMomentums: bigint,
) {
    const result = inspectFeeEpoch(requireFeeProjection(checkpoint, rows, limits), rows, feeEpochMomentums);
    if (result.status !== "settleable") return result;
    const { deletes: _deletes, ...forecast } = result;
    return forecast;
}

/** Quote an existing sender bucket and forecast its earliest conditional credit from the pinned queue. */
export function forecastS3SenderFeeAtCheckpoint(
    checkpoint: FeeEpochCheckpoint, rows: readonly StateProjectionRow[], limits: StateProjectionLimits,
    { epoch, sender, uncoveredCost, serviceUnits }: {
        readonly epoch: bigint; readonly sender: Uint8Array; readonly uncoveredCost: bigint; readonly serviceUnits: bigint;
    },
) {
    if (typeof epoch !== "bigint" || epoch < 0n || epoch > maxU64 || sender.length !== 20 || !sender.some(Boolean)) {
        throw new RangeError("Invalid S3 sender fee selection");
    }
    const identity = requireFeeProjection(checkpoint, rows, limits);
    const result = { checkpoint: identity, epoch, sender: Buffer.from(sender).toString("hex") };
    const policy = projectedS3RewardPolicy(rows, identity.height);
    if (policy === null) return { ...result, status: "inactive-policy" } as const;
    const storage = settlementRows(rows);
    if (storage.some(relayPaused)) return { ...result, status: "relay-paused" } as const;

    const queue = new Map<bigint, { epoch: bigint; finalityHeight: bigint; senderBuckets: bigint }>();
    for (const row of storage) {
        if (row.key[0] !== feeEpochTag) continue;
        const load = readProjectedFeeEpoch(row);
        if (load.epoch <= epoch) queue.set(load.epoch, { ...load, senderBuckets: 0n });
    }
    if (!queue.has(epoch)) return { ...result, status: "sender-not-queued" } as const;

    let grossThroughPage = 0n;
    const selectedEpochSenders: ReturnType<typeof readProjectedSenderFee>[] = [];
    for (const row of storage) {
        const tag = row.key[0];
        if (tag !== pillarFeeTag && tag !== draftSubmitterFeeTag) continue;
        if (row.key.length < 9) throw new Error("Invalid projected pending fee key");
        const bucketEpoch = row.key.readBigUInt64BE(1);
        if (bucketEpoch > epoch) continue;
        const load = queue.get(bucketEpoch);
        if (!load) throw new Error("Projected pending fees have no queued epoch");
        if (tag === pillarFeeTag) {
            grossThroughPage += readProjectedPillarFee(row).amount;
        } else {
            const bucket = readProjectedSenderFee(row);
            load.senderBuckets++;
            if (bucketEpoch < epoch) grossThroughPage += bucket.amount;
            else selectedEpochSenders.push(bucket);
        }
    }
    selectedEpochSenders.sort((left, right) => Buffer.compare(left.sender, right.sender));
    const index = selectedEpochSenders.findIndex((bucket) => bucket.sender.equals(sender));
    if (index === -1) return { ...result, status: "sender-not-queued" } as const;
    const pageIndex = Math.floor(index / policy.maxSenderBuckets);
    const pageEnd = (pageIndex + 1) * policy.maxSenderBuckets;
    for (const bucket of selectedEpochSenders.slice(0, pageEnd)) grossThroughPage += bucket.amount;
    const counters = readFeeCounters(rows.find(({ key }) => key.equals(feeCountersKey))?.value);
    const [collected, burned, credited, rewards] = [0, 1, 2, 3].map((slot) => word(counters, slot * wordBytes));
    if (!feeGuardHolds(collected, burned, credited, rewards) || grossThroughPage > collected - burned - credited) {
        return { ...result, status: "counter-guard" } as const;
    }

    const { epochs } = estimateS3FeeEpochTimings([...queue.values()], {
        ...policy, fromHeight: BigInt(identity.height), lastUpdateHeight: readProjectedLastUpdateHeight(rows),
    });
    const selected = epochs[epochs.length - 1];
    const pendingFees = selectedEpochSenders[index].amount;
    return {
        ...result,
        status: "forecast",
        pendingFees,
        ...splitSettlementFeeBucket(pendingFees, true),
        page: pageIndex + 1,
        maturityHeight: selected.maturityHeight,
        earliestCreditHeight: selected.firstUpdateHeight + BigInt(pageIndex) * policy.updateMinMomentums,
        fee: quoteProvingFee({ pendingFees, uncoveredCost, serviceUnits, activeAtSettlement: true }),
    } as const;
}

function inspectFeeEpoch(
    identity: ReturnType<typeof requireFeeProjection>, rows: readonly StateProjectionRow[], feeEpochMomentums: bigint,
    rewardPolicy = projectedS3RewardPolicy(rows, identity.height),
) {
    if (rewardPolicy !== null && feeEpochMomentums !== rewardPolicy.feeEpochMomentums) {
        throw new Error("Fee epoch length differs from the proved S3 reward policy");
    }
    const storage = settlementRows(rows);
    const queue = storage.filter(({ key }) => key[0] === feeEpochTag).sort((a, b) => Buffer.compare(a.key, b.key));
    if (queue.length === 0) return { checkpoint: identity, status: "empty-queue" } as const;
    const head = queue[0];
    const { epoch, finalityHeight } = readProjectedFeeEpoch(head);
    const maturity = feeEpochMaturityHeight(epoch, finalityHeight, feeEpochMomentums);
    const result = { checkpoint: identity, epoch, firstMaturityHeight: maturity };
    if (maturity === null || BigInt(identity.height) < maturity) return { ...result, status: "immature" } as const;
    if (storage.some(relayPaused)) return { ...result, status: "relay-paused" } as const;

    const epochRows = storage.filter(({ key }) => key.subarray(1, 9).equals(head.key.subarray(1)));
    const pillarBuckets = epochRows.filter(({ key }) => key[0] === pillarFeeTag);
    const senderBuckets = epochRows.filter(({ key }) => key[0] === draftSubmitterFeeTag);
    if (senderBuckets.length > 0 && rewardPolicy === null) {
        throw new Error("S3 fee rows require an active reward policy");
    }
    senderBuckets.sort((a, b) => Buffer.compare(a.key, b.key));
    const senderPage = senderBuckets.slice(0, rewardPolicy?.maxSenderBuckets ?? 0);
    const serviced = [...pillarBuckets, ...senderPage];

    const rewardAddresses = new Map<string, string>();
    for (const { key, value } of rows) {
        if (!hasPrefix(key, pillarRegistrations)) continue;
        const name = decodeProjectedPillarName(value, 10);
        if (!matchesPillarName(name, key.subarray(pillarRegistrations.length)) ||
                value.subarray(2 * wordBytes, 2 * wordBytes + 12).some((byte) => byte !== 0)) {
            throw new Error("Invalid projected Pillar registration");
        }
        if (value.readBigInt64BE(7 * wordBytes - 8) === 0n) {
            rewardAddresses.set(name, value.toString("hex", 2 * wordBytes + 12, 3 * wordBytes));
        }
    }

    let burned = 0n;
    let credited = 0n;
    const credits = new Map<string, bigint>();
    for (const { key, value } of serviced) {
        let address: string | undefined;
        let amount: bigint;
        if (key[0] === pillarFeeTag) {
            const fee = readProjectedPillarFee({ key, value });
            address = rewardAddresses.get(fee.name);
            amount = fee.amount;
        } else {
            const fee = readProjectedSenderFee({ key, value });
            address = fee.sender.toString("hex");
            amount = fee.amount;
        }
        const split = splitSettlementFeeBucket(amount, address !== undefined);
        burned += split.burned;
        credited += split.credited;
        if (address !== undefined) credits.set(address, (credits.get(address) ?? 0n) + split.credited);
    }

    const counters = readFeeCounters(storage.find(({ key }) => key.length === 1 && key[0] === 0x1b)?.value);
    const [collected, previouslyBurned, previouslyCredited, rewards] = [0, 1, 2, 3].map((slot) => word(counters, slot * wordBytes));
    if (!feeGuardHolds(collected, previouslyBurned + burned, previouslyCredited + credited, rewards)) {
        return { ...result, status: "counter-guard" } as const;
    }
    const rewardCredits = [...credits.keys()].sort().map((address) => ({ address, amount: credits.get(address)! }));
    const deletes = serviced.map(({ key }) => Buffer.concat([settlementStorage, key]));
    if (senderPage.length === senderBuckets.length) deletes.push(Buffer.concat([settlementStorage, head.key]));
    deletes.sort(Buffer.compare);
    return { ...result, status: "settleable", burned, credited, rewardCredits, deletes } as const;
}

/** Materialize the V1 storage rows written and deleted by settleNextFeeEpoch. */
export function planFeeEpochStorageUpdateAtCheckpoint(
    checkpoint: FeeEpochCheckpoint, rows: readonly StateProjectionRow[], limits: StateProjectionLimits,
    feeEpochMomentums: bigint,
) {
    const result = inspectFeeEpoch(requireFeeProjection(checkpoint, rows, limits), rows, feeEpochMomentums);
    return materializeFeeEpoch(result, rows);
}

function materializeFeeEpoch(result: ReturnType<typeof inspectFeeEpoch>, rows: readonly StateProjectionRow[]) {
    const puts: StateProjectionRow[] = [];
    if (result.status !== "settleable") return { ...result, puts, deletes: [] as Buffer[] };

    const byKey = new Map(rows.map(({ key, value }) => [key.toString("hex"), value]));
    const counters = Buffer.from(readFeeCounters(byKey.get(feeCountersKey.toString("hex"))));
    encodeWord(word(counters, wordBytes) + result.burned).copy(counters, wordBytes);
    encodeWord(word(counters, 2 * wordBytes) + result.credited).copy(counters, 2 * wordBytes);
    puts.push({ key: Buffer.from(feeCountersKey), value: counters });
    for (const { address, amount } of result.rewardCredits) {
        const key = rewardDepositKey(Buffer.from(address, "hex"));
        const oldDeposit = readRewardDeposit(byKey.get(key.toString("hex")));
        const value = Buffer.from(oldDeposit);
        encodeWord(word(oldDeposit, 0) + amount).copy(value);
        puts.push({ key, value });
    }

    return { ...result, puts };
}

/** Reconstruct the rate check, Settlement storage patch and unsigned burn descendant of an Update receive. */
export function planSettlementFeeUpdateAtCheckpoint(
    checkpoint: FeeEpochCheckpoint, rows: readonly StateProjectionRow[], limits: StateProjectionLimits,
    { feeEpochMomentums, updateMinMomentums }: {
        readonly feeEpochMomentums: bigint; readonly updateMinMomentums: bigint;
    },
) {
    if (typeof updateMinMomentums !== "bigint" || updateMinMomentums < 0n || updateMinMomentums >= (1n << 64n)) {
        throw new RangeError("Invalid Settlement update interval");
    }
    const identity = requireFeeProjection(checkpoint, rows, limits);
    const rewardPolicy = projectedS3RewardPolicy(rows, identity.height);
    if (rewardPolicy !== null && updateMinMomentums !== rewardPolicy.updateMinMomentums) {
        throw new Error("Update interval differs from the proved S3 reward policy");
    }
    const lastUpdateHeight = readProjectedLastUpdateHeight(rows);
    const earliestUpdateHeight = BigInt.asUintN(64, lastUpdateHeight + updateMinMomentums);
    const context = { checkpoint: identity, lastUpdateHeight, earliestUpdateHeight };
    if (BigInt(identity.height) < earliestUpdateHeight) {
        return { ...context, status: "update-too-recent", puts: [], deletes: [], burnSend: null } as const;
    }

    const fee = materializeFeeEpoch(inspectFeeEpoch(identity, rows, feeEpochMomentums, rewardPolicy), rows);
    const burnSend = fee.status === "settleable" && fee.burned > 0n ? {
        ...settlementZnnSend,
        toAddress: "z1qxemdeddedxt0kenxxxxxxxxxxxxxxxxh9amk0",
        amount: fee.burned,
        data: Buffer.from(burnSelector),
    } : null;
    const update = { key: Buffer.from(lastUpdateKey), value: encodeWord(BigInt(identity.height)) };
    return { ...context, status: "ready", feeStatus: fee.status, puts: [update, ...fee.puts], deletes: fee.deletes, burnSend } as const;
}

/** Reconstruct the storage patch and unsigned ZNN descendant of a valid CollectReward receive. */
export function planSettlementFeeRewardCollectionAtCheckpoint(
    checkpoint: FeeEpochCheckpoint, rows: readonly StateProjectionRow[], limits: StateProjectionLimits, caller: Uint8Array,
) {
    if (caller.length !== 20) throw new Error("Expected a 20-byte Settlement reward caller");
    const identity = requireFeeProjection(checkpoint, rows, limits);
    const blocked = { checkpoint: identity, puts: [], deletes: [], rewardSend: null } as const;
    if (settlementRows(rows).some(relayPaused)) return { ...blocked, status: "relay-paused" } as const;

    const key = rewardDepositKey(caller);
    const deposit = readRewardDeposit(rows.find((row) => row.key.equals(key))?.value);
    const amount = word(deposit, 0);
    if (amount === 0n) return { ...blocked, status: "nothing-to-withdraw" } as const;

    const counters = readFeeCounters(rows.find((row) => row.key.equals(feeCountersKey))?.value);
    const [collected, burned, credited, rewards] = [0, 1, 2, 3].map((slot) => word(counters, slot * wordBytes));
    const nextRewards = rewards + amount;
    if (!feeGuardHolds(collected, burned, credited, nextRewards)) return { ...blocked, status: "counter-guard" } as const;

    const value = Buffer.from(counters);
    encodeWord(nextRewards).copy(value, 3 * wordBytes);
    return {
        checkpoint: identity,
        status: "collectable",
        puts: [{ key: Buffer.from(feeCountersKey), value }],
        deletes: [key],
        rewardSend: { ...settlementZnnSend, toAddress: Buffer.from(caller), amount, data: Buffer.alloc(0) },
    } as const;
}
