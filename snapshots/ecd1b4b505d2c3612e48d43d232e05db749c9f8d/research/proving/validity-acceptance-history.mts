import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { maxSettlementAssetFlows, readSettlementWithdrawalDebits, settlementAssetFlowBytes } from "./settlement-asset-flow.mts";
import { sp1V61VerifierInputs } from "./sp1-plonk/statement.mts";
import { decodeValiditySubmissionCall, hasValiditySubmissionSelector, sizeSubmitValidityBatch } from "./submission-resources.mts";

const claimTag = Buffer.from("zeno:settlement-claim:v1\0", "ascii");
const registryTag = Buffer.from("zeno:validity-verifier:v1\0", "ascii");
const settlementAccount = "01b3b6e5adcb4d0cad7fcef33598c6318c6318c0";
const maxU64 = (1n << 64n) - 1n;
const registryHeaderBytes = 33;
const releaseKeyBytes = 34_368;

interface BlockPosition {
    readonly height: bigint;
    readonly hash: string;
}

/** Identities from a successful Settlement receive authenticated on the selected branch. */
export interface ConfirmedSettlementReceive {
    readonly chainIdentifier: bigint;
    readonly acknowledgedMomentum: BlockPosition;
    readonly confirmingMomentum: BlockPosition;
    readonly receive: BlockPosition;
    /** AccountBlock.Previous(), which uses the first descendant's predecessor when present. */
    readonly settlementPredecessor: BlockPosition;
}

export interface ConfirmedValidityReceive extends ConfirmedSettlementReceive {
    readonly fromBlockHash: string;
}

/** A send authenticated by the reader on the same branch as the receive. */
export interface ConfirmedValiditySend {
    readonly chainIdentifier: bigint;
    readonly hash: string;
    /** Raw 20-byte account addresses in lowercase hexadecimal. */
    readonly sender: string;
    readonly destination: string;
    readonly data: Uint8Array;
}

export interface SettlementAcceptanceContext {
    readonly chainIdentifier: bigint;
    readonly acknowledgedMomentum: BlockPosition;
    readonly settlementPredecessor: BlockPosition;
}

/** Policy facts from the replayed pre-receive account store and acknowledged momentum. */
export interface HistoricalValidityPolicy {
    readonly context: SettlementAcceptanceContext;
    readonly genesisHash: string;
    readonly domainId: number;
    readonly executionProfile: number;
    readonly submissionsPaused: boolean;
    readonly stfProgramVKey: string;
    readonly registryId: string;
    readonly epoch: bigint;
    readonly activationHeight: bigint;
    readonly maxBatchGas: bigint;
    readonly registryPayload: Uint8Array;
}

type ReadHistoricalPolicy = (context: SettlementAcceptanceContext, domainId: number) =>
    HistoricalValidityPolicy | null | Promise<HistoricalValidityPolicy | null>;

type ReadConfirmedValiditySend = (hash: string) =>
    ConfirmedValiditySend | null | Promise<ConfirmedValiditySend | null>;

/** The exact arguments of the registered SP1 verifier. */
export interface HistoricalValidityProof {
    readonly registryPayload: Uint8Array;
    readonly programVKey: Uint8Array;
    readonly publicValues: Uint8Array;
    readonly wrappedProof: Uint8Array;
}

/** A proved protocol-v2 batch row from the momentum that confirmed its receive. */
export interface HistoricalValidityBatchRecord {
    readonly checkpoint: BlockPosition & { readonly chainIdentifier: bigint };
    readonly domainId: number;
    readonly batchId: bigint;
    readonly submittedAtHeight: bigint;
    readonly firstInputSeq: bigint;
    readonly lastInputSeq: bigint;
    readonly preStateRoot: string;
    readonly postStateRoot: string;
    readonly inputRoot: string;
    readonly receiptRoot: string;
    readonly eventRoot: string;
    readonly outboxRoot: string;
    readonly daHash: string;
    readonly daMode: number;
    readonly assetFlowSummary: Uint8Array;
    readonly proofData: Uint8Array;
}

export interface ValidityReplayClaimInputs {
    readonly chainIdentifier: bigint;
    readonly genesisHash: Uint8Array;
    readonly domainId: number;
    readonly batchId: bigint;
    readonly start: { readonly ordinal: bigint; readonly hash: Uint8Array };
    readonly end: { readonly ordinal: bigint; readonly hash: Uint8Array };
    readonly firstInputSeq: bigint;
    readonly lastInputSeq: bigint;
    readonly inputRoot: string;
    readonly preStateRoot: string;
    readonly postStateRoot: string;
    readonly totalBatchFees: bigint;
    readonly totalBatchGas: bigint;
    readonly depositCredits: readonly { readonly assetId: string; readonly amount: bigint }[];
}

export type VerifyRegisteredValidityProof = (proof: HistoricalValidityProof) => boolean | Promise<boolean>;

function isU64(value: bigint): boolean {
    return typeof value === "bigint" && value >= 0n && value <= maxU64;
}

function isNonzeroHash(value: string): boolean {
    return typeof value === "string" && value.length === 64 && !/[^0-9a-f]/.test(value) && value !== "0".repeat(64);
}

function requirePosition(position: BlockPosition): void {
    if (!isU64(position.height) || position.height === 0n || !isNonzeroHash(position.hash)) {
        throw new Error("Invalid historical block position");
    }
}

function samePosition(left: BlockPosition, right: BlockPosition): boolean {
    return left.height === right.height && left.hash === right.hash;
}

export function settlementAcceptanceContext(receipt: ConfirmedSettlementReceive): SettlementAcceptanceContext {
    const { chainIdentifier, acknowledgedMomentum, confirmingMomentum, receive, settlementPredecessor } = receipt;
    requirePosition(acknowledgedMomentum);
    requirePosition(confirmingMomentum);
    requirePosition(receive);
    requirePosition(settlementPredecessor);
    if (!isU64(chainIdentifier) || acknowledgedMomentum.height >= confirmingMomentum.height ||
        settlementPredecessor.height >= receive.height) {
        throw new Error("Invalid receipt chain or historical block order");
    }
    return {
        chainIdentifier, acknowledgedMomentum: { ...acknowledgedMomentum }, settlementPredecessor: { ...settlementPredecessor },
    };
}

/** Resolve the wrapper for authenticated acceptance evidence and a linked send claim. */
export async function readHistoricalValidityVerifier(
    receipt: ConfirmedSettlementReceive, submittedAtHeight: bigint, claim: Uint8Array, readPolicy: ReadHistoricalPolicy,
) {
    return resolveHistoricalValidityVerifier(historicalBatchContext(receipt, submittedAtHeight), claim, readPolicy);
}

function historicalBatchContext(receipt: ConfirmedSettlementReceive, submittedAtHeight: bigint): SettlementAcceptanceContext {
    const expected = settlementAcceptanceContext(receipt);
    if (submittedAtHeight !== expected.acknowledgedMomentum.height) {
        throw new Error("Batch submission height differs from the receive acknowledgment");
    }
    return expected;
}

function readHistoricalValidityClaim(claim: Uint8Array): Buffer {
    if (claim.byteLength < 540 || claim.byteLength > 540 + maxSettlementAssetFlows * settlementAssetFlowBytes) {
        throw new Error("Invalid Settlement validity claim size");
    }
    const publicValues = Buffer.from(claim);
    if (!publicValues.subarray(0, claimTag.length).equals(claimTag) ||
        publicValues.readUInt16BE(69) !== 2 || publicValues.readUInt16BE(71) !== 1 ||
        publicValues.readUInt16BE(73) !== 1) {
        throw new Error("Unsupported Settlement validity claim profile");
    }
    const flowCount = publicValues.readUInt32BE(536);
    if (flowCount > maxSettlementAssetFlows || publicValues.length !== 540 + flowCount * settlementAssetFlowBytes) {
        throw new Error("Invalid validity claim asset flow size");
    }
    return publicValues;
}

async function resolveHistoricalValidityVerifier(
    expected: SettlementAcceptanceContext, claim: Uint8Array, readPolicy: ReadHistoricalPolicy,
) {
    const publicValues = readHistoricalValidityClaim(claim);
    const domainId = publicValues.readUInt32BE(65);
    const stfProgramVKey = publicValues.toString("hex", 103, 135);
    const registryId = publicValues.toString("hex", 135, 167);
    const epoch = publicValues.readBigUInt64BE(167);
    const totalBatchGas = publicValues.readBigUInt64BE(528);
    if (publicValues.readBigUInt64BE(25) !== expected.chainIdentifier || !isNonzeroHash(stfProgramVKey) ||
        !isNonzeroHash(registryId)) {
        throw new Error("Invalid validity claim chain or key identity");
    }

    const policy = await readPolicy(expected, domainId);
    if (policy === null) throw new Error("Historical validity policy is unavailable");
    if (policy.context.chainIdentifier !== expected.chainIdentifier ||
        !samePosition(policy.context.acknowledgedMomentum, expected.acknowledgedMomentum) ||
        !samePosition(policy.context.settlementPredecessor, expected.settlementPredecessor) ||
        policy.domainId !== domainId || policy.genesisHash !== publicValues.toString("hex", 33, 65)) {
        throw new Error("Historical validity policy differs from the receive context");
    }
    if (policy.executionProfile !== 2 || policy.submissionsPaused ||
        !isU64(policy.activationHeight) || policy.activationHeight === 0n ||
        expected.acknowledgedMomentum.height < policy.activationHeight ||
        !isU64(policy.maxBatchGas) || policy.maxBatchGas === 0n || totalBatchGas > policy.maxBatchGas) {
        throw new Error("Historical validity policy does not permit the batch");
    }
    if (policy.stfProgramVKey !== stfProgramVKey || policy.registryId !== registryId || policy.epoch !== epoch) {
        throw new Error("Validity claim keys or epoch differ from the historical policy");
    }

    if (policy.registryPayload.byteLength !== registryHeaderBytes + releaseKeyBytes || policy.registryPayload[0] !== 1) {
        throw new Error("Unsupported historical SP1 v6.1.0 registry profile");
    }
    const payload = Buffer.from(policy.registryPayload);
    if (createHash("sha3-256").update(registryTag).update(payload).digest("hex") !== registryId) {
        throw new Error("Invalid historical SP1 v6.1.0 registry payload");
    }
    return {
        context: expected, domainId, stfProgramVKey, registryId, epoch, publicValues,
        vkRoot: payload.subarray(1, registryHeaderBytes), wrapKey: payload.subarray(registryHeaderBytes),
    };
}

function readAbiWord(data: Buffer, offset: number): bigint {
    return BigInt("0x" + data.toString("hex", offset, offset + 32));
}

/** Match the original claim's input and accounting commitments to one replayed batch. */
export function assertValidityClaimMatchesReplay(claim: Uint8Array, replay: ValidityReplayClaimInputs): void {
    assertValidityPublicValuesMatchReplay(readHistoricalValidityClaim(claim), replay);
}

function assertValidityPublicValuesMatchReplay(publicValues: Buffer, replay: ValidityReplayClaimInputs): void {
    if (publicValues.readBigUInt64BE(25) !== replay.chainIdentifier || !publicValues.subarray(33, 65).equals(replay.genesisHash) ||
        publicValues.readUInt32BE(65) !== replay.domainId || publicValues.readBigUInt64BE(75) !== replay.batchId ||
        publicValues.readBigUInt64BE(175) !== replay.start.ordinal || !publicValues.subarray(207, 239).equals(replay.start.hash) ||
        publicValues.readBigUInt64BE(183) !== replay.end.ordinal || !publicValues.subarray(239, 271).equals(replay.end.hash) ||
        publicValues.readBigUInt64BE(191) !== replay.firstInputSeq || publicValues.readBigUInt64BE(199) !== replay.lastInputSeq ||
        publicValues.toString("hex", 271, 303) !== replay.preStateRoot || publicValues.toString("hex", 303, 335) !== replay.postStateRoot ||
        publicValues.toString("hex", 335, 367) !== replay.inputRoot) {
        throw new Error("Historical validity claim differs from the replayed batch boundary");
    }
    if (readAbiWord(publicValues, 496) !== replay.totalBatchFees || publicValues.readBigUInt64BE(528) !== replay.totalBatchGas) {
        throw new Error("Historical validity claim differs from the replayed fees or gas");
    }
    const deposits = new Map(replay.depositCredits.map(({ assetId, amount }) => [assetId, amount]));
    readSettlementWithdrawalDebits(publicValues.subarray(536), deposits);
}

function decodeLinkedValiditySend(
    chainIdentifier: bigint, sendHash: string, send: ConfirmedValiditySend | null,
) {
    if (send === null || send.hash !== sendHash || send.chainIdentifier !== chainIdentifier ||
        send.destination !== settlementAccount) {
        throw new Error("Historical send differs from the Settlement receive reference");
    }
    const { claim, wrappedProof } = decodeValiditySubmissionCall(send.data);
    if (send.sender !== claim.toString("hex", 83, 103)) {
        throw new Error("Historical send differs from the validity claim submitter");
    }
    return { claim, wrappedProof };
}

/** Recover the exact verification inputs from the send referenced by an authenticated successful receive. */
export async function readLinkedHistoricalValidityBatch(
    receipt: ConfirmedValidityReceive, submittedAtHeight: bigint,
    readConfirmedSend: ReadConfirmedValiditySend, readPolicy: ReadHistoricalPolicy,
) {
    const expected = historicalBatchContext(receipt, submittedAtHeight);
    const sendHash = receipt.fromBlockHash;
    if (!isNonzeroHash(sendHash)) throw new Error("Invalid Settlement receive send reference");
    const { claim, wrappedProof } = decodeLinkedValiditySend(expected.chainIdentifier, sendHash, await readConfirmedSend(sendHash));
    const verifier = await resolveHistoricalValidityVerifier(expected, claim, readPolicy);
    return { ...verifier, sendHash, wrappedProof };
}

/** Verify an accepted batch using the fixed v6.1.0 backend and its historical inputs. */
export async function verifyLinkedHistoricalValidityBatch(
    receipt: ConfirmedValidityReceive, submittedAtHeight: bigint,
    readConfirmedSend: ReadConfirmedValiditySend, readPolicy: ReadHistoricalPolicy,
    verifyRegisteredProof: VerifyRegisteredValidityProof,
) {
    const batch = await readLinkedHistoricalValidityBatch(receipt, submittedAtHeight, readConfirmedSend, readPolicy);
    return verifyHistoricalProof(batch, verifyRegisteredProof);
}

function requireBatchCheckpoint(receipt: ConfirmedValidityReceive, record: HistoricalValidityBatchRecord): void {
    if (record.checkpoint.chainIdentifier !== receipt.chainIdentifier ||
        !samePosition(record.checkpoint, receipt.confirmingMomentum)) {
        throw new Error("Batch record checkpoint differs from the confirming momentum");
    }
}

function copyBatchRecord(record: HistoricalValidityBatchRecord) {
    if (record.proofData.byteLength !== sizeSubmitValidityBatch(0).proofBytes ||
        record.assetFlowSummary.byteLength < 4 ||
        record.assetFlowSummary.byteLength > 4 + maxSettlementAssetFlows * settlementAssetFlowBytes) {
        throw new Error("Invalid historical validity batch record size");
    }
    return {
        ...record, checkpoint: { ...record.checkpoint },
        proofData: Buffer.from(record.proofData), assetFlowSummary: Buffer.from(record.assetFlowSummary),
    };
}

function matchesBatchRecordClaim(claim: Buffer, expected: HistoricalValidityBatchRecord): boolean {
    const hashes = [
        expected.preStateRoot, expected.postStateRoot, expected.inputRoot, expected.receiptRoot,
        expected.eventRoot, expected.outboxRoot, expected.daHash,
    ];
    return claim.readUInt32BE(65) === expected.domainId && claim.readBigUInt64BE(75) === expected.batchId &&
        claim.readBigUInt64BE(191) === expected.firstInputSeq && claim.readBigUInt64BE(199) === expected.lastInputSeq &&
        hashes.every((hash, index) => claim.toString("hex", 271 + index * 32, 303 + index * 32) === hash) &&
        claim[495] === expected.daMode && claim.subarray(536).equals(expected.assetFlowSummary);
}

function matchesBatchRecord(claim: Buffer, proof: Buffer, expected: HistoricalValidityBatchRecord): boolean {
    return matchesBatchRecordClaim(claim, expected) && proof.equals(expected.proofData);
}

/** Compare a locally reconstructed execution claim with its proved batch row and admission replay. */
export function assertArchivedValidityExecutionMatchesReplay(
    executionClaim: Uint8Array, record: HistoricalValidityBatchRecord, replay: ValidityReplayClaimInputs,
): void {
    const claim = readHistoricalValidityClaim(executionClaim);
    assertValidityPublicValuesMatchReplay(claim, replay);
    if (record.checkpoint.chainIdentifier !== replay.chainIdentifier || !matchesBatchRecordClaim(claim, record)) {
        throw new Error("Archived validity batch commitments differ from the execution replay");
    }
}

interface LinkedValidityCall {
    readonly receipt: ConfirmedValidityReceive;
    readonly send: ConfirmedValiditySend;
}

/** Find the unique linked call for a proved row among authenticated Settlement receives. */
export function selectRecordedHistoricalValidityCall<T extends LinkedValidityCall>(
    record: HistoricalValidityBatchRecord, calls: readonly T[],
): T {
    const expected = copyBatchRecord(record);
    let selected: T | undefined;
    for (const call of calls) {
        const { receipt, send } = call;
        requireBatchCheckpoint(receipt, expected);
        if (receipt.acknowledgedMomentum.height !== expected.submittedAtHeight ||
            !hasValiditySubmissionSelector(send.data)) continue;
        if (!isNonzeroHash(receipt.fromBlockHash)) throw new Error("Invalid Settlement receive send reference");
        const { claim, wrappedProof } = decodeLinkedValiditySend(receipt.chainIdentifier, receipt.fromBlockHash, send);
        if (matchesBatchRecord(claim, wrappedProof, expected)) {
            if (selected !== undefined) throw new Error("Multiple Settlement receives match the recorded batch");
            selected = call;
        }
    }
    if (selected === undefined) throw new Error("No Settlement receive matches the recorded batch");
    return selected;
}

/** Verify the historical proof of the selected on-chain batch row. */
export async function verifyRecordedHistoricalValidityBatch(
    receipt: ConfirmedValidityReceive, record: HistoricalValidityBatchRecord,
    readConfirmedSend: ReadConfirmedValiditySend, readPolicy: ReadHistoricalPolicy,
    verifyRegisteredProof: VerifyRegisteredValidityProof,
    replay?: ValidityReplayClaimInputs,
) {
    requireBatchCheckpoint(receipt, record);
    const expected = copyBatchRecord(record);
    const batch = await readLinkedHistoricalValidityBatch(
        receipt, expected.submittedAtHeight, readConfirmedSend, readPolicy,
    );
    if (!matchesBatchRecord(batch.publicValues, batch.wrappedProof, expected)) {
        throw new Error("Historical validity claim or proof differs from the recorded batch");
    }
    if (replay) assertValidityClaimMatchesReplay(batch.publicValues, replay);
    return verifyHistoricalProof(batch, verifyRegisteredProof);
}

/** Verify a batch using an authenticated archive and the policy at its selected receive. */
export async function verifyArchivedHistoricalValidityBatch<
    Checkpoint extends { readonly chainIdentifier: number; readonly height: number; readonly hash: { toString(): string } },
    Call extends LinkedValidityCall,
>(
    domainId: number, batchId: bigint,
    readers: {
        findAcceptance(domainId: number, batchId: bigint): Promise<{
            readonly confirmingMomentum: Checkpoint;
            readonly record: HistoricalValidityBatchRecord;
        } | null>;
        readConfirmedCalls(confirmingMomentum: Checkpoint, acknowledgedHeight: bigint): Promise<readonly Call[]>;
        readPolicy(selection: {
            readonly call: Call;
            readonly confirmingMomentum: Checkpoint;
            readonly context: SettlementAcceptanceContext;
            readonly domainId: number;
        }): Promise<HistoricalValidityPolicy | null>;
    },
    verifyRegisteredProof: VerifyRegisteredValidityProof,
    replay?: ValidityReplayClaimInputs,
) {
    const acceptance = await readers.findAcceptance(domainId, batchId);
    if (!acceptance) throw new Error("Verified validity batch is unavailable");
    const { confirmingMomentum } = acceptance;
    const record = copyBatchRecord(acceptance.record);
    if (record.domainId !== domainId || record.batchId !== batchId) {
        throw new Error("Proved batch identity differs from the requested batch");
    }
    const { chainIdentifier, height, hash } = confirmingMomentum;
    if (!Number.isSafeInteger(chainIdentifier) || !Number.isSafeInteger(height) ||
        record.checkpoint.chainIdentifier !== BigInt(chainIdentifier) ||
        !samePosition(record.checkpoint, { height: BigInt(height), hash: hash.toString() })) {
        throw new Error("Batch record checkpoint differs from the confirming momentum");
    }
    const calls = await readers.readConfirmedCalls(confirmingMomentum, record.submittedAtHeight);
    const call = selectRecordedHistoricalValidityCall(record, calls);
    const batch = await verifyRecordedHistoricalValidityBatch(
        call.receipt, record, (hash) => hash === call.send.hash ? call.send : null,
        (context, domainId) => readers.readPolicy({ call, confirmingMomentum, context, domainId }),
        verifyRegisteredProof, replay,
    );
    return { receipt: call.receipt, batch };
}

async function verifyHistoricalProof(
    batch: Awaited<ReturnType<typeof readLinkedHistoricalValidityBatch>>,
    verifyRegisteredProof: VerifyRegisteredValidityProof,
) {
    const registryPayload = Buffer.concat([Buffer.of(1), batch.vkRoot, batch.wrapKey]);
    const [programVKey] = sp1V61VerifierInputs(
        batch.stfProgramVKey, { registryId: batch.registryId, registryPayload }, batch.publicValues, batch.wrappedProof,
    );
    const verified = await verifyRegisteredProof({
        registryPayload,
        programVKey,
        publicValues: Buffer.from(batch.publicValues),
        wrappedProof: Buffer.from(batch.wrappedProof),
    });
    if (verified !== true) throw new Error("Historical Settlement validity proof verification failed");
    return batch;
}
