import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { acceptRoundRobinPrefix } from "../../../phase-2/improvements/round-robin-proposer.mts";
import { maxWitnessBytes, prepareBatchWitnessAtCheckpoint } from "../sp1-wasm/batch-witness-range.mts";
import type { DecodeDaBundle, prepareBatchWitnessRange, SettlementBatchCheckpoint } from "../sp1-wasm/batch-witness-range.mts";
import {
    minimumValiditySequenceWorkAfterPriceUpdateAtCheckpoint, quoteValiditySubmissionAtCheckpoint,
    type CheckpointIdentity, type CheckpointValidityCapacityBudget,
} from "../validity-batch-planning.mts";
import { decodeValiditySubmissionCall, type DynamicPlasmaConfiguration } from "../submission-resources.mts";
import { maxBatchInputs } from "../batch-budget.mts";
import { computeV1StateProjectionRoot, decodeProjectedPillarName } from "../election-state-projection.mts";
import type { StateProjectionLimits, StateProjectionRow } from "../election-state-projection.mts";
import { evaluateS3BatchFeeAccrual, planBatchFeeAccrual, readActiveS3RewardPolicy } from "../fee-epoch-projection.mts";
import type { VerifyRegisteredValidityProof } from "../validity-acceptance-history.mts";
import { replaySettlementExecutorRosterFromState, settlementExecutorTreeKeys } from "../settlement-executor-roster.mts";
import {
    encodeSettlementProposerActivity, encodeSettlementProposerSchedule, encodeSettlementProposerTimeouts,
    readSettlementProposerScheduleAtCheckpoint, restoreSettlementProposerMembers,
    settlementProposerActivityKey, settlementProposerScheduleKey, settlementProposerTimeoutsKey,
} from "../settlement-proposer-schedule.mts";

const scalarModulus = 0x30644e72_e131a029_b85045b6_8181585d_2833e848_79b97091_43e1f593_f0000001n;
const releaseKeyDigest = "5a093a2fcb46394f5cadfe55c44d4d572fad9cec7aeb38026b0278322ef07fac";
const recursionRoot = Buffer.from("002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352", "hex");
const registryTag = Buffer.from("zeno:validity-verifier:v1\0");
const witnessTag = Buffer.from("zeno:admitted-batch-witness:v2\0");
const admissionTag = Buffer.from("zeno:admission-witness:v1\0");
const claimTag = Buffer.from("zeno:settlement-claim:v1\0");
const maxU64 = (1n << 64n) - 1n;
const wrappedProofBytes = 964;
const registryHeaderBytes = 33;
const releaseKeyBytes = 34_368;
const settlementStorage = Buffer.from("0301b3b6e5adcb4d0cad7fcef33598c6318c6318c004", "hex");
const zero = Buffer.alloc(32);

interface RegistrySelection {
    readonly registryId: string;
    readonly registryPayload: Uint8Array;
}

/** Active domain policy supplied by an authenticated Settlement state reader. */
export interface RegisteredValidityBatch extends RegistrySelection {
    readonly chainIdentifier: bigint;
    readonly genesisHash: string;
    readonly domainId: number;
    readonly stfProgramVKey: string;
    readonly epoch: bigint;
    readonly maxBatchGas: bigint;
}

/** Provenance supplied from a checked SP1 setup record for the selected ELF. */
export interface Sp1ProgramSetup {
    readonly elfSha256: string;
    readonly programVKey: string;
}

interface PreparedClaimContext {
    readonly checkpoint: SettlementBatchCheckpoint;
    readonly policy: Omit<RegisteredValidityBatch, "registryPayload">;
}

interface PreparedValidityReplay {
    readonly witness: Uint8Array;
    readonly decodeDaBundle: DecodeDaBundle;
    readonly witnessByteCap?: number;
}

interface SettlementProofReader {
    read(height: number, key: Uint8Array): Promise<{
        readonly height: number;
        readonly root: { getBytes(): Uint8Array };
        readonly value: Uint8Array | null;
    }>;
}

type TrustedValidityStateRoot = { readonly height: number; readonly stateRoot: Uint8Array };
type TrustedValidityCheckpoint = CheckpointIdentity & TrustedValidityStateRoot;

type PreparedSubmissionCapacity = CheckpointValidityCapacityBudget["capacity"] & {
    readonly beneficiary: { getBytes(): Uint8Array };
};

interface PreparedSubmissionReaders {
    readonly settlement: SettlementProofReader;
    readonly state: SettlementProofReader;
    readProvingContext(domainId: number, endOrdinal: bigint, genesis: Uint8Array): Promise<{
        readonly momentum: CheckpointIdentity;
        readonly context: { readonly checkpoint: SettlementBatchCheckpoint; readonly policy: RegisteredValidityBatch };
    } | null>;
    readCapacity(submitter: Uint8Array): Promise<PreparedSubmissionCapacity>;
}

interface PreparedSubmissionPriceReaders extends PreparedSubmissionReaders {
    readPriceConfiguration(): Promise<Pick<PreparedSubmissionCapacity, "checkpoint" | "frontier" | "sporkEnforced"> & {
        readonly configuration: DynamicPlasmaConfiguration | null;
    }>;
}

interface ProposerAcceptanceContext {
    readonly maxMembers: number;
    /** Complete nonempty V1 state projection at the trusted checkpoint. */
    readonly roster: {
        readonly version: number;
        readonly rows: readonly StateProjectionRow[];
        readonly limits: StateProjectionLimits;
    };
    /** Fee epoch length of the node configuration used for this rehearsal. */
    readonly feeEpochMomentums: bigint;
    /** Sender of the Settlement call that carries the prepared claim. */
    readonly sender: Uint8Array;
    /** Head confirmations resolved in the same pre-acceptance view. */
    readonly history: {
        readonly checkpoint: CheckpointIdentity;
        readonly domainId: number;
        readonly receiveHeights: ReadonlyMap<bigint, bigint>;
    };
}

function checkedStateReader(trusted: TrustedValidityStateRoot, reader: SettlementProofReader) {
    const { height } = trusted;
    const stateRoot = Buffer.from(trusted.stateRoot);
    return async (key: Uint8Array) => {
        const row = await reader.read(height, key);
        if (row.height !== height || !stateRoot.equals(row.root.getBytes())) {
            throw new Error("Settlement proof uses a different checkpoint root");
        }
        return row.value === null ? null : Buffer.from(row.value);
    };
}

function hash32(value: string, field: string): Buffer {
    if (typeof value !== "string" || value.length !== 64 || /[^0-9a-f]/.test(value)) {
        throw new Error(`Invalid ${field}`);
    }
    return Buffer.from(value, "hex");
}

function requireScalar(word: Buffer, field: string): void {
    if (BigInt(`0x${word.toString("hex")}`) >= scalarModulus) {
        throw new Error(`${field} is outside the BN254 scalar field`);
    }
}

function readUint256BE(bytes: Buffer, offset: number): bigint {
    return BigInt(`0x${bytes.toString("hex", offset, offset + 32)}`);
}

function writeUint256BE(bytes: Buffer, offset: number, value: bigint): void {
    Buffer.from(value.toString(16).padStart(64, "0"), "hex").copy(bytes, offset);
}

function programWord(programVKey: string): Buffer {
    const key = hash32(programVKey, "SP1 program verification key");
    requireScalar(key, "SP1 program verification key");
    if (key.equals(zero)) throw new Error("SP1 program verification key is zero");
    return key;
}

function resolveWrapper(registration: RegistrySelection): Buffer {
    if (registration.registryPayload.byteLength !== registryHeaderBytes + releaseKeyBytes) {
        throw new Error("Unsupported SP1 v6.1.0 registry profile");
    }
    const payload = Buffer.from(registration.registryPayload);
    if (payload[0] !== 1) {
        throw new Error("Unsupported SP1 v6.1.0 registry profile");
    }
    const expected = hash32(registration.registryId, "verifier registry id");
    const digest = createHash("sha3-256").update(registryTag).update(payload).digest();
    if (!digest.equals(expected)) throw new Error("SP1 verifier registry payload differs from its id");
    const keyDigest = createHash("sha256").update(payload.subarray(registryHeaderBytes)).digest();
    if (keyDigest.toString("hex") !== releaseKeyDigest ||
        !payload.subarray(1, registryHeaderBytes).equals(recursionRoot)) {
        throw new Error("SP1 registry differs from the pinned v6.1.0 wrapper");
    }
    return keyDigest.subarray(0, 4);
}

function maskedDigest(publicValues: Uint8Array): Buffer {
    const digest = createHash("sha256").update(publicValues).digest();
    digest[0] &= 0x1f;
    return digest;
}

function readPreparedClaim(claim: Uint8Array): Buffer {
    if (claim.byteLength < 540 || claim.byteLength > 2_076) {
        throw new Error("Invalid reconstructed validity claim size");
    }
    const publicValues = Buffer.from(claim);
    if (!publicValues.subarray(0, claimTag.length).equals(claimTag) ||
        publicValues.readUInt16BE(69) !== 2 || publicValues.readUInt16BE(71) !== 1 ||
        publicValues.readUInt16BE(73) !== 1 || publicValues[495] !== 0) {
        throw new Error("Unsupported version 2 claim profile");
    }
    const flowCount = publicValues.readUInt32BE(536);
    if (flowCount > 16 || publicValues.length !== 540 + 96 * flowCount) {
        throw new Error("Invalid reconstructed asset flow size");
    }
    return publicValues;
}

function requireDomainPolicy(publicValues: Buffer, policy: Omit<RegisteredValidityBatch, "registryPayload">): void {
    if (publicValues.readBigUInt64BE(25) !== policy.chainIdentifier ||
        !publicValues.subarray(33, 65).equals(hash32(policy.genesisHash, "registered genesis hash")) ||
        publicValues.readUInt32BE(65) !== policy.domainId || typeof policy.maxBatchGas !== "bigint" ||
        policy.maxBatchGas <= 0n || policy.maxBatchGas > maxU64 ||
        publicValues.readBigUInt64BE(528) > policy.maxBatchGas) {
        throw new Error("Prepared range differs from the active domain policy");
    }
}

/** Recheck a prepared claim against a newly opened SDK proving context. */
export function assertPreparedValidityClaimAtCheckpoint(claim: Uint8Array, selection: PreparedClaimContext): void {
    assertClaimBoundary(readPreparedClaim(claim), selection);
}

function assertClaimBoundary(publicValues: Buffer, selection: PreparedClaimContext): void {
    const { checkpoint, policy } = selection;
    requireDomainPolicy(publicValues, policy);
    if (!publicValues.subarray(103, 135).equals(programWord(policy.stfProgramVKey)) ||
        !publicValues.subarray(135, 167).equals(hash32(policy.registryId, "verifier registry id")) ||
        publicValues.readBigUInt64BE(167) !== policy.epoch) {
        throw new Error("Prepared claim uses a different program, registry or epoch");
    }

    const { start, end, nextBatchId } = checkpoint.prefix;
    if (publicValues.readBigUInt64BE(25) !== checkpoint.chainIdentifier ||
        !publicValues.subarray(33, 65).equals(checkpoint.genesisHash) ||
        publicValues.readUInt32BE(65) !== checkpoint.domainId ||
        publicValues.readBigUInt64BE(75) !== nextBatchId ||
        publicValues.readBigUInt64BE(175) !== start.ordinal || publicValues.readBigUInt64BE(183) !== end.ordinal ||
        !publicValues.subarray(207, 239).equals(start.hash.getBytes()) ||
        !publicValues.subarray(239, 271).equals(end.hash.getBytes()) ||
        !publicValues.subarray(271, 303).equals(checkpoint.preStateRoot)) {
        throw new Error("Prepared claim uses a different Settlement batch boundary");
    }
}

/** Check the native ordinal, fee and custody constraints using verified Settlement storage reads. */
export async function assertPreparedValidityAccountingAtCheckpoint(
    claim: Uint8Array, selection: PreparedClaimContext,
    trusted: TrustedValidityStateRoot, storage: SettlementProofReader,
): Promise<void> {
    const publicValues = readPreparedClaim(claim);
    assertClaimBoundary(publicValues, selection);
    await assertValidityAccounting(publicValues, selection.checkpoint, trusted, storage);
}

/** Reconstruct accounting facts from the bound witness for the proposed layout without ordinal rows. */
export async function assertReplayBackedValidityAccountingAtCheckpoint(
    claim: Uint8Array, selection: PreparedClaimContext, trusted: TrustedValidityStateRoot, storage: SettlementProofReader,
    replay: PreparedValidityReplay,
): Promise<void> {
    const publicValues = readPreparedClaim(claim);
    assertClaimBoundary(publicValues, selection);
    await replayValidityAccounting(publicValues, selection, trusted, storage, replay);
}

async function replayValidityAccounting(
    publicValues: Buffer, selection: PreparedClaimContext, trusted: TrustedValidityStateRoot,
    storage: SettlementProofReader, replay: PreparedValidityReplay,
) {
    const prepared = prepareBatchWitnessAtCheckpoint(
        replay.witness, selection.checkpoint, replay.decodeDaBundle, 2, replay.witnessByteCap,
    );
    requireMatchingWitnessClaim(prepared, publicValues, prepared.witness);
    return assertValidityAccounting(publicValues, selection.checkpoint, trusted, storage, {
        firstGlobal: prepared.firstInputSeq, lastGlobal: prepared.lastInputSeq,
    });
}

async function assertValidityAccounting(
    publicValues: Buffer, checkpoint: SettlementBatchCheckpoint, trusted: TrustedValidityStateRoot, storage: SettlementProofReader,
    replay?: { readonly firstGlobal: bigint; readonly lastGlobal: bigint },
) {
    const { domainId, prefix: { start, end, nextBatchId } } = checkpoint;
    const count = end.ordinal - start.ordinal;
    if (count <= 0n || count > BigInt(maxBatchInputs) || nextBatchId === maxU64) {
        throw new Error("Invalid native Settlement input range");
    }
    const readRow = checkedStateReader(trusted, storage);
    const domain = Buffer.alloc(4);
    domain.writeUInt32BE(domainId);
    async function read(key: Uint8Array, size: number, allowAbsent = false): Promise<Buffer> {
        const value = await readRow(key);
        if (value === null && allowAbsent) return Buffer.alloc(size);
        if (value?.byteLength !== size) throw new Error("Missing or malformed Settlement accounting row");
        return value;
    }
    function ordinalKey(prefix: number, ordinal: bigint): Buffer {
        const position = Buffer.alloc(8);
        position.writeBigUInt64BE(ordinal);
        return Buffer.concat([Buffer.of(prefix), domain, position]);
    }
    async function readOrdinalBounds() {
        const firstRow = read(ordinalKey(0x20, start.ordinal), 64);
        const [first, last] = await Promise.all([
            firstRow, count === 1n ? firstRow : read(ordinalKey(0x20, end.ordinal - 1n), 64),
        ]);
        return { firstGlobal: first.readBigUInt64BE(24), lastGlobal: last.readBigUInt64BE(24) };
    }

    const stateKey = Buffer.concat([Buffer.of(0x23), domain]);
    const [state, { firstGlobal, lastGlobal }] = await Promise.all([
        read(stateKey, 208),
        replay ?? readOrdinalBounds(),
    ]);
    const tipOrdinal = state.readBigUInt64BE(32);
    const tipGlobal = state.readBigUInt64BE(72);
    if (state.readBigUInt64BE(80) !== start.ordinal ||
        !state.subarray(88, 120).equals(start.hash.getBytes()) ||
        state.readBigUInt64BE(120) !== start.lastGlobalIndex || state.readBigUInt64BE(128) !== nextBatchId ||
        end.ordinal > tipOrdinal) {
        throw new Error("Settlement accounting cursor differs from the prepared range");
    }
    const atTip = end.ordinal === tipOrdinal;
    if ((start.ordinal > 0n && firstGlobal <= start.lastGlobalIndex) || lastGlobal - firstGlobal < count - 1n ||
        lastGlobal > tipGlobal || publicValues.readBigUInt64BE(191) !== firstGlobal ||
        publicValues.readBigUInt64BE(199) !== lastGlobal || (atTip &&
            (lastGlobal !== tipGlobal || !state.subarray(40, 72).equals(end.hash.getBytes())))) {
        throw new Error(replay ? "Replayed ordinal bounds differ from the proved Settlement state" :
            "Prepared claim differs from the native Settlement ordinal rows");
    }
    if (replay && !atTip) {
        const retained = await readRow(ordinalKey(0x24, end.ordinal));
        if (retained === null || !retained.equals(end.hash.getBytes())) {
            throw new Error("Replayed claim differs from the retained Settlement endpoint");
        }
    }
    const collected = readUint256BE(state, 144);
    const accrued = readUint256BE(state, 176);
    const fees = readUint256BE(publicValues, 496);
    const nextAccrued = accrued + fees;
    if (nextAccrued > collected || (atTip && nextAccrued !== collected)) {
        throw new Error("Prepared fees differ from the native Settlement fee guard");
    }

    const flows = [];
    let previousAsset: Buffer | undefined;
    for (let offset = 540; offset < publicValues.length; offset += 96) {
        const assetId = publicValues.subarray(offset, offset + 32);
        const credit = readUint256BE(publicValues, offset + 32);
        const withdrawal = readUint256BE(publicValues, offset + 64);
        if (assetId.subarray(0, 22).some((byte) => byte !== 0) ||
            (previousAsset && previousAsset.compare(assetId) >= 0) || (credit === 0n && withdrawal === 0n)) {
            throw new Error("Prepared claim has a noncanonical Settlement asset flow");
        }
        flows.push({ assetId, credit, withdrawal });
        previousAsset = assetId;
    }
    const reservations = await Promise.all(flows.map(async ({ assetId, credit, withdrawal }) => {
        const key = Buffer.concat([Buffer.of(0x07), domain, assetId]);
        const [, counters] = await Promise.all([
            read(Buffer.concat([Buffer.of(0x16), domain, assetId]), 32),
            read(key, 96, true),
        ]);
        const deposited = readUint256BE(counters, 0);
        if (credit > deposited) throw new Error("Prepared deposit credit exceeds the proved total deposited");
        const reserved = readUint256BE(counters, 32) + withdrawal;
        if (reserved + readUint256BE(counters, 64) > deposited) {
            throw new Error("Prepared withdrawal exceeds proved unreserved escrow");
        }
        if (withdrawal === 0n) return null;
        const replacement = Buffer.from(counters);
        writeUint256BE(replacement, 32, reserved);
        return { key: Buffer.concat([settlementStorage, key]), expected: counters, replacement };
    }));
    return { stateKey, state, tipOrdinal, nextAccrued, custodyUpdates: reservations.filter((update) => update !== null) };
}

function matchesPillarName(row: Buffer, words: number, name: Buffer): boolean {
    const offset = words * 32;
    const start = offset + 32;
    const end = start + name.length;
    return row.length === start + Math.ceil(name.length / 32) * 32 &&
        readUint256BE(row, 0) === BigInt(offset) && readUint256BE(row, offset) === BigInt(name.length) &&
        row.subarray(start, end).equals(name) && row.subarray(end).every((byte) => byte === 0);
}

function isPillarName(name: string): boolean {
    return name.length <= 40 && name.match(/^[A-Za-z0-9]+(?:[-._][A-Za-z0-9]+)*$/)?.[0] === name;
}

/** Verify a nominated executor and Pillar using a proof reader over complete V1 tree keys. */
export async function assertPreparedValidityExecutorAtCheckpoint(
    claim: Uint8Array, selection: PreparedClaimContext, pillarName: string,
    trusted: TrustedValidityStateRoot, state: SettlementProofReader,
): Promise<void> {
    const publicValues = readPreparedClaim(claim);
    assertClaimBoundary(publicValues, selection);
    if (!isPillarName(pillarName)) throw new Error("Invalid Settlement executor Pillar name");
    const pillarHash = createHash("sha3-256").update(pillarName, "ascii").digest();
    if (await readValidityExecutorPillar(publicValues, pillarHash, trusted, state) !== pillarName) {
        throw new Error("Claim submitter does not match an active Settlement executor");
    }
}

async function readValidityExecutorPillar(
    publicValues: Buffer, pillarHash: Buffer, trusted: TrustedValidityStateRoot, state: SettlementProofReader,
): Promise<string> {
    const keys = settlementExecutorTreeKeys(pillarHash);
    const read = checkedStateReader(trusted, state);
    const [executor, registration] = await Promise.all([
        read(keys.executor),
        read(keys.registration),
    ]);
    if (executor === null || executor.length < 160 || readUint256BE(executor, 96) !== 0n ||
        !executor.subarray(44, 64).equals(publicValues.subarray(83, 103))) {
        throw new Error("Claim submitter does not match an active Settlement executor");
    }
    const pillarName = decodeProjectedPillarName(executor, 4);
    const name = Buffer.from(pillarName, "ascii");
    if (!isPillarName(pillarName) || !createHash("sha3-256").update(name).digest().equals(pillarHash)) {
        throw new Error("Claim submitter does not match an active Settlement executor");
    }
    if (registration === null || !matchesPillarName(registration, 10, name) || readUint256BE(registration, 192) !== 0n) {
        throw new Error("Settlement executor Pillar registration is inactive or unavailable");
    }
    return pillarName;
}

/** Recheck the exact claim and estimate resources for its submitter at the context's trusted momentum. */
export function quotePreparedValiditySubmissionAtCheckpoint(
    claim: Uint8Array, selection: PreparedClaimContext, trustedMomentum: CheckpointIdentity,
    budget: CheckpointValidityCapacityBudget & { readonly capacity: PreparedSubmissionCapacity },
) {
    const publicValues = readPreparedClaim(claim);
    assertClaimBoundary(publicValues, selection);
    if (selection.checkpoint.chainIdentifier !== BigInt(trustedMomentum.chainIdentifier)) {
        throw new Error("Settlement context and trusted momentum use different chains");
    }
    if (!publicValues.subarray(83, 103).equals(budget.capacity.beneficiary.getBytes())) {
        throw new Error("Plasma capacity beneficiary differs from the prepared submitter");
    }
    return quoteValiditySubmissionAtCheckpoint(trustedMomentum, publicValues.readUInt32BE(536), budget);
}

/** Reopen the exact claim through readers pinned to one trusted momentum before quoting submission. */
export async function recheckPreparedValiditySubmissionAtCheckpoint(
    claim: Uint8Array, pillarName: string, trusted: CheckpointIdentity & TrustedValidityStateRoot,
    readers: PreparedSubmissionReaders, budget: Omit<CheckpointValidityCapacityBudget, "capacity">,
) {
    return recheckValiditySubmission(claim, pillarName, trusted, readers, budget);
}

/** Match unsigned call bytes to retained verification outputs before requoting the claim. */
export async function recheckPreparedValidityCallAtCheckpoint(
    call: Uint8Array, expected: { readonly claimSha256: string; readonly proofSha256: string },
    pillarName: string, trusted: TrustedValidityCheckpoint,
    readers: PreparedSubmissionReaders, budget: Omit<CheckpointValidityCapacityBudget, "capacity">,
) {
    const { data, claim, wrappedProof } = decodeValiditySubmissionCall(call);
    const claimDigest = createHash("sha256").update(claim).digest();
    const proofDigest = createHash("sha256").update(wrappedProof).digest();
    if (!claimDigest.equals(hash32(expected.claimSha256, "verified claim digest")) ||
        !proofDigest.equals(hash32(expected.proofSha256, "verified proof digest"))) {
        throw new Error("Validity call differs from the retained claim or proof digest");
    }
    const callSha256 = createHash("sha256").update(data).digest("hex");
    const dataBytes = data.length;
    const quote = await recheckValiditySubmission(claim, pillarName, trusted, readers, { ...budget });
    if (quote.dataBytes !== dataBytes) throw new Error("Validity call size differs from the resource quote");
    return { callSha256, dataBytes, quote };
}

/** Recheck a prepared claim and estimate its minimum work budget after one compatible price update. */
export async function recheckPreparedValiditySubmissionPriceUpdateAtCheckpoint(
    claim: Uint8Array, pillarName: string, trusted: TrustedValidityCheckpoint, readers: PreparedSubmissionPriceReaders,
    budget: Omit<CheckpointValidityCapacityBudget, "capacity">, maxIntervals: number,
) {
    const limits = { ...budget };
    const { publicValues, pinned, selection, capacity } = await reopenPreparedValiditySubmission(
        claim, pillarName, trusted, readers,
    );
    const funding = { ...limits, capacity };
    const current = quotePreparedValiditySubmissionAtCheckpoint(publicValues, selection, pinned, funding);
    const { checkpoint, frontier, sporkEnforced, configuration } = await readers.readPriceConfiguration();
    if (checkpoint.chainIdentifier !== pinned.chainIdentifier || checkpoint.height !== pinned.height ||
        checkpoint.hash.toString() !== pinned.hash) {
        throw new Error("Plasma configuration uses a different checkpoint");
    }
    if (sporkEnforced !== capacity.sporkEnforced || frontier.version !== capacity.frontier.version ||
        frontier.nextFusionPrice !== capacity.frontier.nextFusionPrice || frontier.nextWorkPrice !== capacity.frontier.nextWorkPrice) {
        throw new Error("Plasma configuration pricing differs from the proved submission capacity");
    }
    if (configuration === null) return { current, afterPriceUpdate: { status: "dynamic-pricing-unavailable" as const } };
    const afterPriceUpdate = minimumValiditySequenceWorkAfterPriceUpdateAtCheckpoint(
        pinned, [publicValues.readUInt32BE(536)], funding, { ...configuration, checkpoint }, maxIntervals,
    );
    return { current, afterPriceUpdate };
}

/** Preview a submission using the bound witness and the proposed retired ordinal layout. */
export async function recheckReplayBackedValiditySubmissionAtCheckpoint(
    claim: Uint8Array, pillarName: string, trusted: CheckpointIdentity & TrustedValidityStateRoot,
    readers: PreparedSubmissionReaders, budget: Omit<CheckpointValidityCapacityBudget, "capacity">, replay: PreparedValidityReplay,
) {
    if (replay.witness.byteLength > maxWitnessBytes) throw new Error("Oversized source batch witness");
    return recheckValiditySubmission(claim, pillarName, trusted, readers, budget, {
        ...replay, witness: Buffer.from(replay.witness),
    });
}

async function recheckValiditySubmission(
    claim: Uint8Array, pillarName: string, trusted: CheckpointIdentity & TrustedValidityStateRoot,
    readers: PreparedSubmissionReaders, budget: Omit<CheckpointValidityCapacityBudget, "capacity">, replay?: PreparedValidityReplay,
) {
    const { publicValues, pinned, selection, capacity } = await reopenPreparedValiditySubmission(
        claim, pillarName, trusted, readers, replay,
    );
    return quotePreparedValiditySubmissionAtCheckpoint(publicValues, selection, pinned, { ...budget, capacity });
}

async function reopenPreparedValiditySubmission(
    claim: Uint8Array, pillarName: string, trusted: TrustedValidityCheckpoint,
    readers: PreparedSubmissionReaders, replay?: PreparedValidityReplay,
) {
    const publicValues = readPreparedClaim(claim);
    const pinned = pinValidityCheckpoint(trusted);
    const selection = await readPinnedProvingContext(publicValues, pinned, readers);

    const submitter = Buffer.from(publicValues.subarray(83, 103));
    const [capacity] = await Promise.all([
        readers.readCapacity(submitter),
        replay === undefined
            ? assertPreparedValidityAccountingAtCheckpoint(publicValues, selection, pinned, readers.settlement)
            : assertReplayBackedValidityAccountingAtCheckpoint(publicValues, selection, pinned, readers.settlement, replay),
        assertPreparedValidityExecutorAtCheckpoint(publicValues, selection, pillarName, pinned, readers.state),
    ]);
    return { publicValues, pinned, selection, capacity };
}

function pinValidityCheckpoint(trusted: TrustedValidityCheckpoint) {
    const { chainIdentifier, height, hash, stateRoot } = trusted;
    return { chainIdentifier, height, hash: hash.toString(), stateRoot: Buffer.from(stateRoot) };
}

async function readPinnedProvingContext(
    publicValues: Buffer, pinned: ReturnType<typeof pinValidityCheckpoint>,
    readers: Pick<PreparedSubmissionReaders, "readProvingContext">,
) {
    if (publicValues.readBigUInt64BE(25) !== BigInt(pinned.chainIdentifier)) {
        throw new Error("Prepared claim and trusted momentum use different chains");
    }
    const loaded = await readers.readProvingContext(
        publicValues.readUInt32BE(65), publicValues.readBigUInt64BE(183), Buffer.from(publicValues.subarray(33, 65)),
    );
    if (loaded === null) throw new Error("Validity proving context is unavailable");
    const { momentum, context: selection } = loaded;
    if (momentum.chainIdentifier !== pinned.chainIdentifier || momentum.height !== pinned.height ||
        momentum.hash.toString() !== pinned.hash) {
        throw new Error("Validity proving context uses a different momentum");
    }
    assertClaimBoundary(publicValues, selection);
    resolveWrapper(selection.policy);
    return selection;
}

/** Encode the native batchEntry variable for a verified pillar submission. */
function encodeValidityBatchEntry(publicValues: Buffer, proof: Buffer, pillarName: string, acknowledgment: bigint): Buffer {
    const word = 32;
    const head = Buffer.alloc(17 * word);
    head.writeUInt16BE(publicValues.readUInt16BE(69), word - 2);
    head.writeBigUInt64BE(publicValues.readBigUInt64BE(191), 2 * word - 8);
    head.writeBigUInt64BE(publicValues.readBigUInt64BE(199), 3 * word - 8);
    publicValues.copy(head, 3 * word, 271, 495);
    head[11 * word - 1] = publicValues[495];
    head.writeBigUInt64BE(acknowledgment, 13 * word - 8);
    head.writeBigUInt64BE(acknowledgment, 14 * word - 8);
    head[17 * word - 1] = 1; // BatchStateVerified

    const parts = [head];
    let offset = head.length;
    for (const [field, data] of [
        [11, Buffer.from(pillarName, "ascii")], [14, publicValues.subarray(536)], [15, proof],
    ] as const) {
        head.writeUInt32BE(offset, (field + 1) * word - 4);
        const value = Buffer.alloc(word + Math.ceil(data.length / word) * word);
        value.writeUInt32BE(data.length, word - 4);
        data.copy(value, word);
        parts.push(value);
        offset += value.length;
    }
    return Buffer.concat(parts);
}

/**
 * Plan the draft schedule, cursor, custody and batch writes after proof verification.
 * An uncovered cost in ZNN base units also evaluates a permissionless batch's marginal credit.
 */
export async function planReplayBackedValidityProposerAcceptanceAtCheckpoint(
    claim: Uint8Array, wrappedProof: Uint8Array, trusted: TrustedValidityCheckpoint,
    readers: Pick<PreparedSubmissionReaders, "readProvingContext" | "settlement" | "state">,
    replay: PreparedValidityReplay, proposer: ProposerAcceptanceContext,
    verifyProof: VerifyRegisteredValidityProof, uncoveredCost?: bigint,
) {
    const publicValues = readPreparedClaim(claim);
    if (wrappedProof.byteLength !== wrappedProofBytes) throw new Error("Unexpected SP1 wrapped proof length");
    const proof = Buffer.from(wrappedProof);
    const checkpoint = pinValidityCheckpoint(trusted);
    const domainId = publicValues.readUInt32BE(65);
    if (!publicValues.subarray(83, 103).equals(proposer.sender)) {
        throw new Error("Prepared claim submitter differs from the Settlement sender");
    }
    const { checkpoint: history, domainId: historyDomain, receiveHeights } = proposer.history;
    if (historyDomain !== domainId || history.chainIdentifier !== checkpoint.chainIdentifier ||
        history.height !== checkpoint.height || history.hash.toString() !== checkpoint.hash) {
        throw new Error("Proposer acceptance history uses a different checkpoint or domain");
    }
    if (replay.witness.byteLength > maxWitnessBytes) throw new Error("Oversized source batch witness");
    const genesisHash = publicValues.subarray(33, 65);
    const archiveHeights = new Map(receiveHeights);
    const source = { ...replay, witness: Buffer.from(replay.witness) };
    const feeEpochMomentums = proposer.feeEpochMomentums;
    const key = settlementProposerScheduleKey();
    const timeoutsKey = settlementProposerTimeoutsKey();
    const activityKey = settlementProposerActivityKey();
    const stateRead = checkedStateReader(checkpoint, readers.state);
    const { version, rows, limits } = proposer.roster;
    const currentRoster = replaySettlementExecutorRosterFromState({ ...checkpoint, version }, rows, limits);
    const maxMembers = proposer.maxMembers;
    if (!Number.isSafeInteger(maxMembers) || maxMembers < 0 || currentRoster.length > maxMembers) {
        throw new RangeError("Proposer schedule member limit exceeded");
    }
    const [selection, timeoutsRow, activityRow] = await Promise.all([
        readPinnedProvingContext(publicValues, checkpoint, readers),
        stateRead(timeoutsKey), stateRead(activityKey),
    ]);
    const committed = restoreSettlementProposerMembers(currentRoster, activityRow, timeoutsRow);
    const submitterAddress = publicValues.toString("hex", 83, 103);
    const schedule = await readSettlementProposerScheduleAtCheckpoint({
        checkpoint, domainId, genesisHash, key, maxMembers, submitterAddress,
    }, committed, readers.state);
    const members = committed.map((member, i) => ({ ...member, active: currentRoster[i].active }));
    const activityChanged = committed.some((member, i) => member.active !== members[i].active);
    const submitterKey = members.find((member) => member.active && member.executorAddress === submitterAddress)?.key ?? null;
    const { start, end, nextBatchId } = selection.checkpoint.prefix;
    const domain = publicValues.subarray(65, 69);
    const sequenceKey = Buffer.concat([Buffer.of(0x03), domain]);
    const batchKey = Buffer.concat([Buffer.of(0x02), domain, publicValues.subarray(75, 83)]);
    const read = checkedStateReader(checkpoint, readers.settlement);
    const height = BigInt(checkpoint.height);
    const [{ stateKey, state, tipOrdinal, nextAccrued, custodyUpdates }, sequenceRow, batchRow, rewardPolicy] = await Promise.all([
        replayValidityAccounting(publicValues, selection, checkpoint, readers.settlement, source),
        read(sequenceKey), read(batchKey), readActiveS3RewardPolicy(height, read),
    ]);
    if (batchRow !== null) throw new Error("Settlement batch slot is already occupied");
    if (rewardPolicy !== null && feeEpochMomentums !== rewardPolicy.feeEpochMomentums) {
        throw new Error("Fee epoch length differs from the proved S3 reward policy");
    }
    const sequence = sequenceRow ?? Buffer.alloc(128);
    if (sequence.length !== 128 || readUint256BE(sequence, 0) !== start.ordinal || readUint256BE(sequence, 32) !== nextBatchId ||
        readUint256BE(sequence, 64) > maxU64 || readUint256BE(sequence, 96) > maxU64) {
        throw new Error("Sequence cursor differs from the Settlement prefix");
    }
    const { next, backlogSinceHeight } = acceptRoundRobinPrefix({
        ...schedule, members, height, admittedCount: tipOrdinal,
        eligibilityChangedAt: activityChanged && submitterKey !== null ? height : schedule.eligibilityChangedAt,
        consumedCount: start.ordinal, receiveHeights: archiveHeights,
    }, { submitter: submitterKey, start: start.ordinal, end: end.ordinal });

    const chain = BigInt(checkpoint.chainIdentifier);
    const expected = encodeSettlementProposerSchedule(chain, genesisHash, schedule, committed);
    const value = submitterKey === null ? expected : encodeSettlementProposerSchedule(chain, genesisHash, next,
        members.map((member, i) => ({ ...member, timedOut: next.members[i].timedOut })));
    const scheduleChanged = !expected.equals(value);
    const scheduleUpdate = { key, expected, replacement: scheduleChanged ? value : null };
    const nextTimeouts = encodeSettlementProposerTimeouts(next.members);
    const timeoutsUpdate = {
        key: timeoutsKey, expected: timeoutsRow, replacement: scheduleChanged && !timeoutsRow?.equals(nextTimeouts) ? nextTimeouts : null,
    };
    const activityUpdate = {
        key: activityKey, expected: activityRow,
        replacement: submitterKey !== null && (activityChanged || activityRow === null)
            ? encodeSettlementProposerActivity(members) : null,
    };
    const cursor = {
        from: { ordinal: start.ordinal, hash: Buffer.from(start.hash.getBytes()), lastGlobalIndex: start.lastGlobalIndex, nextBatchId },
        to: { ordinal: end.ordinal, hash: Buffer.from(end.hash.getBytes()), lastGlobalIndex: publicValues.readBigUInt64BE(199),
            nextBatchId: nextBatchId + 1n },
    };
    const replacement = Buffer.from(state);
    replacement.writeBigUInt64BE(cursor.to.ordinal, 80);
    cursor.to.hash.copy(replacement, 88);
    replacement.writeBigUInt64BE(cursor.to.lastGlobalIndex, 120);
    replacement.writeBigUInt64BE(cursor.to.nextBatchId, 128);
    writeUint256BE(replacement, 176, nextAccrued);
    const prefixUpdate = { key: Buffer.concat([settlementStorage, stateKey]), expected: state, replacement };
    const nextSequence = Buffer.from(sequence);
    nextSequence.writeBigUInt64BE(cursor.to.ordinal, 24);
    nextSequence.writeBigUInt64BE(cursor.to.nextBatchId, 56);
    const sequenceUpdate = {
        key: Buffer.concat([settlementStorage, sequenceKey]), expected: sequenceRow, replacement: nextSequence,
    };
    const pillarName = submitterKey === null ? null :
        await readValidityExecutorPillar(publicValues, Buffer.from(submitterKey, "hex"), checkpoint, readers.state);
    const submitter = publicValues.subarray(83, 103);
    const permissionless = pillarName === null && rewardPolicy !== null;
    let attributionUpdate = null;
    if (permissionless) {
        const attributionKey = Buffer.concat([Buffer.of(0x28), batchKey.subarray(1)]);
        if (await read(attributionKey) !== null) throw new Error("S3 batch attribution slot is already occupied");
        attributionUpdate = {
            key: Buffer.concat([settlementStorage, attributionKey]), expected: null, replacement: Buffer.from(submitter),
        };
    }
    const beneficiary = pillarName === null ? (permissionless ? { submitter } : null) : { pillarName };
    const amount = readUint256BE(publicValues, 496);
    const feeUpdates = beneficiary === null ? [] : await planBatchFeeAccrual({
        beneficiary, height, amount, feeEpochMomentums,
    }, read);
    if (await verifyProof({
        registryPayload: Buffer.from(selection.policy.registryPayload),
        programVKey: programWord(selection.policy.stfProgramVKey),
        publicValues: Buffer.from(publicValues),
        wrappedProof: Buffer.from(proof),
    }) !== true) {
        throw new Error("Settlement proof verification rejected the prepared claim");
    }
    const batchUpdate = { key: Buffer.concat([settlementStorage, batchKey]), expected: null,
        replacement: beneficiary === null ? null :
            encodeValidityBatchEntry(publicValues, proof, pillarName ?? "", height) };
    const s3FeeCoverage = permissionless && uncoveredCost !== undefined
        ? evaluateS3BatchFeeAccrual(feeUpdates, { submitter, height, amount, feeEpochMomentums, uncoveredCost })
        : undefined;
    return { checkpoint, domainId, cursor, backlogSinceHeight,
        prefixUpdate, sequenceUpdate, custodyUpdates, batchUpdate, attributionUpdate, feeUpdates,
        scheduleUpdate, timeoutsUpdate, activityUpdate,
        ...(s3FeeCoverage === undefined ? {} : { s3FeeCoverage }) };
}

/** Rehearse the planned writes against the complete V1 projection used to plan them. */
export function projectValidityProposerAcceptance(
    plan: Awaited<ReturnType<typeof planReplayBackedValidityProposerAcceptanceAtCheckpoint>>,
    rows: readonly StateProjectionRow[], limits: StateProjectionLimits,
) {
    if (!computeV1StateProjectionRoot(rows, limits).equals(plan.checkpoint.stateRoot)) {
        throw new Error("Projected V1 StateRoot does not match the acceptance checkpoint");
    }
    const stored = new Map(rows.map(({ key, value }) => [key.toString("hex"), value]));
    const updates = [
        { ...plan.prefixUpdate, field: "prefix" },
        { ...plan.sequenceUpdate, field: "sequence cursor" },
        ...plan.custodyUpdates.map((update) => ({ ...update, field: "custody" })),
        { ...plan.scheduleUpdate, field: "schedule" },
        { ...plan.timeoutsUpdate, field: "proposer timeouts" },
        { ...plan.activityUpdate, field: "proposer activity" },
        { ...plan.batchUpdate, field: "batch entry" },
        ...plan.feeUpdates.map((update) => ({ ...update, field: "fee accrual" })),
    ];
    if (plan.attributionUpdate !== null) updates.push({ ...plan.attributionUpdate, field: "batch submitter" });
    const replacements = new Map<string, Buffer | null>();
    const inserted: StateProjectionRow[] = [];
    for (const { key, expected, replacement, field } of updates) {
        const id = key.toString("hex");
        if (replacements.has(id)) throw new Error("Duplicate row in the Settlement acceptance plan");
        const current = stored.get(id);
        if (expected === null ? current !== undefined : !current?.equals(expected)) {
            throw new Error(`Projected Settlement ${field} differs from the acceptance plan`);
        }
        replacements.set(id, replacement);
        if (current === undefined && replacement !== null) inserted.push({ key: Buffer.from(key), value: Buffer.from(replacement) });
    }
    const nextRows = rows.map((row) => {
        const replacement = replacements.get(row.key.toString("hex"));
        return replacement ? { key: row.key, value: Buffer.from(replacement) } : row;
    }).concat(inserted);
    return { rows: nextRows, stateRoot: computeV1StateProjectionRoot(nextRows, limits) };
}

/** Build the five public input words for the registered SP1 v6.1.0 SHA-256 profile. */
export function sp1V61VerifierInputs(
    programVKey: string, registration: RegistrySelection, publicValues: Uint8Array, wrapped: Uint8Array,
): readonly [Buffer, Buffer, Buffer, Buffer, Buffer] {
    const program = programWord(programVKey);
    const selector = resolveWrapper(registration);
    if (wrapped.byteLength !== wrappedProofBytes) throw new Error("Unexpected SP1 wrapped proof length");
    const header = Buffer.from(wrapped.subarray(0, 100));
    const exit = header.subarray(4, 36);
    const root = header.subarray(36, 68);
    if (!header.subarray(0, 4).equals(selector) || !exit.equals(zero) || !root.equals(recursionRoot)) {
        throw new Error("SP1 proof envelope differs from the approved wrapper profile");
    }
    const nonce = header.subarray(68, 100);
    requireScalar(nonce, "SP1 proof nonce");
    return [program, maskedDigest(publicValues), exit, root, nonce];
}

function requireMatchingWitnessClaim(prepared: ReturnType<typeof prepareBatchWitnessRange>, publicValues: Buffer, witness: Buffer) {
    if (prepared.version !== 2 || !witness.subarray(0, witnessTag.length).equals(witnessTag)) {
        throw new Error("Unsupported version 2 batch witness profile");
    }

    const metadata = witness.subarray(witnessTag.length, witnessTag.length + 132);
    const contextOffset = witnessTag.length + 132 + 4 + admissionTag.length;
    if (!witness.subarray(contextOffset, contextOffset + 44).equals(publicValues.subarray(25, 69)) ||
        metadata.readBigUInt64BE() !== prepared.batchId || publicValues.readBigUInt64BE(75) !== prepared.batchId ||
        !metadata.subarray(8, 40).equals(prepared.preStateRoot) ||
        !metadata.subarray(40).equals(publicValues.subarray(83, 175)) ||
        publicValues.readBigUInt64BE(175) !== prepared.start || publicValues.readBigUInt64BE(183) !== prepared.end ||
        publicValues.readBigUInt64BE(191) !== prepared.firstInputSeq || publicValues.readBigUInt64BE(199) !== prepared.lastInputSeq ||
        !publicValues.subarray(207, 239).equals(prepared.startPrefixHash) ||
        !publicValues.subarray(239, 271).equals(prepared.endPrefixHash) ||
        !publicValues.subarray(271, 303).equals(prepared.preStateRoot) ||
        !publicValues.subarray(303, 335).equals(prepared.postStateRoot) ||
        !publicValues.subarray(463, 495).equals(prepared.daHash) ||
        readUint256BE(publicValues, 496) !== prepared.totalBatchFees ||
        publicValues.readBigUInt64BE(528) !== prepared.totalBatchGas) {
        throw new Error("Reconstructed claim differs from the prepared witness");
    }
    return metadata;
}

/** Bind both independently prepared inputs before proving with the selected ELF. */
export function bindRegisteredValidityBatch(
    prepared: ReturnType<typeof prepareBatchWitnessRange> & { readonly plannedAssetFlowIds?: readonly string[] },
    reconstructed: Uint8Array,
    policy: RegisteredValidityBatch, guestElfSha256: string, setup: Sp1ProgramSetup,
) {
    const program = programWord(policy.stfProgramVKey);
    const elf = hash32(guestElfSha256, "guest ELF digest");
    if (!elf.equals(hash32(setup.elfSha256, "setup ELF digest")) ||
        !program.equals(programWord(setup.programVKey))) {
        throw new Error("SP1 setup does not match the selected guest and program registration");
    }
    const selector = resolveWrapper(policy);
    const witness = Buffer.from(prepared.witness);
    const publicValues = readPreparedClaim(reconstructed);
    const metadata = requireMatchingWitnessClaim(prepared, publicValues, witness);
    requireDomainPolicy(publicValues, policy);
    const plannedAssets = prepared.plannedAssetFlowIds;
    if (plannedAssets !== undefined && (plannedAssets.length !== publicValues.readUInt32BE(536) ||
        plannedAssets.some((assetId, index) => {
            const offset = 540 + index * 96;
            return publicValues.toString("hex", offset, offset + 32) !== assetId ||
                publicValues.subarray(offset + 32, offset + 96).every((byte) => byte === 0);
        }))) {
        throw new Error("Reconstructed asset flows differ from the planned submission");
    }

    const registryId = hash32(policy.registryId, "verifier registry id");
    program.copy(metadata, 60);
    registryId.copy(metadata, 92);
    metadata.writeBigUInt64BE(policy.epoch, 124);
    program.copy(publicValues, 103);
    registryId.copy(publicValues, 135);
    publicValues.writeBigUInt64BE(policy.epoch, 167);
    return { witness, publicValues, publicValuesDigest: maskedDigest(publicValues), selector };
}
