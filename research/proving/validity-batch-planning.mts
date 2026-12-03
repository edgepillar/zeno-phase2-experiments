import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { evaluateRoundRobinProposer, validateProposerTiming, type PrefixSubmission, type RoundRobinView } from "../../phase-2/improvements/round-robin-proposer.mts";
import { auditPendingBatchGas, maxBatchInputs, selectBatchBudgetPrefix, type BatchBudgetPolicy, type BudgetInput } from "./batch-budget.mts";
import {
    auditBatchWitnessBytesAtCheckpoint, auditBatchWitnessReplayAtCheckpoint, FirstInputWitnessTooLarge, maxWitnessBytes,
    measureBatchWitnessPrefixAtCheckpoint, prepareBatchWitnessAtCheckpoint, readAdmissionWitnessHeadAtCheckpoint,
    requireWitnessByteLimit, type DecodeDaBundle, type ObserveWitnessReplayInput, type SettlementBatchCheckpoint,
} from "./sp1-wasm/batch-witness-range.mts";
import {
    maximumSubmissionBasePlasma, minimumSubmissionResources, projectDynamicPlasmaPrices, quoteAdditionalFusionCollateral,
    quoteCancelFuseSend, quoteFuseSend, quoteFusionRefundReceive, quoteSubmissionResources,
    remainingSubmissionCapacity, sizeSubmitValidityBatch, splitDynamicMomentumBasePlasma, submissionPrices,
    type DynamicPlasmaConfiguration, type MomentumBasePlasmaUsage, type SubmissionSnapshot,
} from "./submission-resources.mts";
import type { ConfirmedValidityReceive } from "./validity-acceptance-history.mts";

interface AssetUse {
    readonly assetId: string;
    readonly hasNonzeroFlow: boolean;
}

/** An admitted input and its asset effects from replay at the selected pre-state. */
export interface ReplayedBudgetInput extends BudgetInput {
    readonly assetUses: readonly AssetUse[];
}

export interface ValiditySubmissionBudget {
    readonly snapshot: SubmissionSnapshot;
    readonly workPlasmaBudget: bigint;
    readonly remainingMomentumBasePlasma?: bigint;
    /** Null projects the data price before method pricing is qualified. */
    readonly methodPlasma: bigint | null;
}

export interface CheckpointIdentity {
    readonly chainIdentifier: number;
    readonly height: number;
    readonly hash: { toString(): string };
}

interface CheckpointPlanningWindow {
    readonly checkpoint: CheckpointIdentity;
    readonly start: { readonly ordinal: bigint };
    readonly admittedEnd: bigint;
    readonly maxBatchGas: bigint;
}

interface CheckpointWitnessWindow extends CheckpointPlanningWindow {
    readonly genesisHash: { getBytes(): Uint8Array };
    readonly domainId: number;
    readonly nextBatchId: bigint;
    readonly preStateRoot: Uint8Array;
    readonly start: SettlementBatchCheckpoint["prefix"]["start"];
    readonly replayEnd: SettlementBatchCheckpoint["prefix"]["end"];
}

type CheckpointHeadWindow = Pick<CheckpointWitnessWindow,
    "checkpoint" | "genesisHash" | "domainId" | "start" | "replayEnd" | "admittedEnd">;

type ValidityHeadWitness = { readonly admissionPage: Uint8Array } | Omit<ValidityWitnessBudget, "maxBytes">;

type ReadConfirmedValidityHead = (sendHash: string, checkpoint: CheckpointIdentity, expectedDeployment?: string) => Promise<{
    readonly verifiedThrough: CheckpointIdentity;
    readonly consumedDeployment?: string;
    readonly receipt: Pick<ConfirmedValidityReceive,
        "chainIdentifier" | "fromBlockHash" | "acknowledgedMomentum" | "confirmingMomentum">;
}>;

export interface CheckpointProposerSchedule extends Pick<RoundRobinView,
    "domainId" | "epochLength" | "timeout" | "permissionlessTimeout" | "eligibilityChangedAt" | "members"> {
    readonly checkpoint: CheckpointIdentity;
    readonly submitter: PrefixSubmission["submitter"];
}

type CheckpointPlasmaConfiguration = DynamicPlasmaConfiguration & { readonly checkpoint: CheckpointIdentity };

export interface CheckpointValiditySubmissionBudget extends Omit<ValiditySubmissionBudget, "snapshot"> {
    readonly pricing: Omit<SubmissionSnapshot, "availablePlasma"> & { readonly checkpoint: CheckpointIdentity };
    readonly availablePlasma: bigint;
}

export interface CheckpointValidityCapacityBudget
    extends Omit<CheckpointValiditySubmissionBudget, "pricing" | "availablePlasma" | "remainingMomentumBasePlasma"> {
    readonly capacity: CheckpointValiditySubmissionBudget["pricing"] & {
        readonly confirmedFusionPlasma: bigint;
        readonly maxBasePlasmaInMomentum: bigint | null;
    };
    readonly unconfirmedFusionSpent: bigint;
    readonly momentumBasePlasmaUsed: bigint;
}

type CollateralPayerBudget = Omit<CheckpointValidityCapacityBudget, "methodPlasma">;

export interface ValidityWitnessBudget {
    readonly source: Uint8Array;
    readonly maxBytes: number;
    readonly decodeDaBundle: DecodeDaBundle;
}

export interface PendingValidityWitnessPage {
    readonly inputs: readonly BudgetInput[];
    readonly source: Uint8Array;
    readonly endHash: SettlementBatchCheckpoint["prefix"]["end"]["hash"];
}

interface FallbackWitnessBudget extends Omit<ValidityWitnessBudget, "source"> {
    readonly decodeExecutionResult: (bytes: Uint8Array) => {
        readonly outbox: readonly ({ readonly kind: 0 } | {
            readonly kind: 1;
            readonly assetId: { getBytes(): Uint8Array };
            readonly amount: bigint;
        })[];
    };
}

type PagedValidityWindow = CheckpointWitnessWindow & { readonly admittedTip: CheckpointWitnessWindow["start"] };

interface ActivationValidityWitnessPage extends PendingValidityWitnessPage {
    readonly anchor: Pick<PagedValidityWindow, "checkpoint" | "domainId" | "start" | "admittedTip">;
}

interface WitnessSizedValidityPlan {
    readonly start: bigint;
    readonly end: bigint;
    readonly authorizedGas: bigint;
    readonly submission: { readonly assetFlowIds: readonly string[] } | null;
    readonly witnessBytes: number;
    readonly witnessContext: {
        readonly momentum: CheckpointIdentity;
        readonly domainId: number;
        readonly sourceSha256: string;
    };
}

interface SubmissionEstimate extends ReturnType<typeof sizeSubmitValidityBatch> {
    readonly assetFootprint: number;
    readonly assetFlowCount: number;
    readonly basePlasma: bigint;
}

const assetPadding = "0".repeat(44);
const maxU64 = (1n << 64n) - 1n;
const maxAssetFootprint = 16;
// One input may contribute a deposit, 32 outbox messages and a refund.
const maxAssetUsesPerInput = 34;

function witnessSourceDigest(source: Uint8Array): string {
    return createHash("sha256").update(source).digest("hex");
}

function replayCheckpoint(window: CheckpointWitnessWindow): SettlementBatchCheckpoint {
    return {
        chainIdentifier: BigInt(window.checkpoint.chainIdentifier), genesisHash: window.genesisHash.getBytes(),
        domainId: window.domainId, preStateRoot: window.preStateRoot,
        prefix: { nextBatchId: window.nextBatchId, start: window.start, end: window.replayEnd },
    };
}

/** Resolve the current head through a successful receive proved on the planning branch. */
export async function readPendingValidityHeadAtCheckpoint(
    window: CheckpointHeadWindow | CheckpointWitnessWindow,
    witness: ValidityHeadWitness | undefined,
    readConfirmedReceive: ReadConfirmedValidityHead,
) {
    const { start, admittedEnd, replayEnd, domainId } = window;
    const { ordinal } = start;
    if (ordinal > admittedEnd) throw new Error("Invalid admitted range");
    if (ordinal === admittedEnd) return null;
    if (!witness || replayEnd.ordinal <= ordinal || replayEnd.ordinal > admittedEnd) {
        throw new Error("Bounded replay witness required for the admitted head");
    }
    const { chainIdentifier, height, hash } = window.checkpoint;
    const checkpoint = { chainIdentifier, height, hash: hash.toString() };
    let head: ReturnType<typeof readAdmissionWitnessHeadAtCheckpoint>;
    if ("admissionPage" in witness) {
        head = readAdmissionWitnessHeadAtCheckpoint(witness.admissionPage, {
            chainIdentifier: BigInt(chainIdentifier), genesisHash: window.genesisHash.getBytes(), domainId,
            prefix: { start, end: replayEnd },
        });
    } else {
        if (!("preStateRoot" in window)) throw new Error("Batch witness requires the accepted L2 checkpoint");
        head = auditBatchWitnessReplayAtCheckpoint(
            witness.source, replayCheckpoint(window), maxWitnessBytes, witness.decodeDaBundle,
        ).head;
    }
    const { verifiedThrough, receipt, consumedDeployment } =
        await readConfirmedReceive(head.sourceSendHash, checkpoint, head.consumedDeployment);
    if (!sameCheckpoint(checkpoint, verifiedThrough) || receipt.chainIdentifier !== BigInt(chainIdentifier)) {
        throw new Error("Receive history uses a different checkpoint");
    }
    const { acknowledgedMomentum, confirmingMomentum } = receipt;
    if (receipt.fromBlockHash !== head.sourceSendHash ||
        acknowledgedMomentum.height !== head.acknowledgedMomentum.height ||
        acknowledgedMomentum.hash !== head.acknowledgedMomentum.hash) {
        throw new Error("Confirmed receive differs from the admitted head");
    }
    if (consumedDeployment !== head.consumedDeployment) {
        throw new Error("Confirmed receive deployment commitment differs from the admitted head");
    }
    const confirmationHeight = confirmingMomentum.height;
    if (confirmationHeight <= acknowledgedMomentum.height || confirmationHeight > BigInt(height) ||
        (confirmationHeight === BigInt(height) && confirmingMomentum.hash !== checkpoint.hash)) {
        throw new Error("Receive confirmation is outside the checkpoint history");
    }
    return { checkpoint, domainId, ordinal, confirmationHeight };
}

/** Evaluate the proving turn from the same checkpoint as the pending admission. */
export async function evaluatePendingValidityProposerAtCheckpoint(
    window: CheckpointHeadWindow | CheckpointWitnessWindow,
    witness: ValidityHeadWitness | undefined, schedule: CheckpointProposerSchedule,
    readConfirmedReceive: ReadConfirmedValidityHead,
) {
    const { domainId, start, admittedEnd } = window;
    const { chainIdentifier, height, hash } = window.checkpoint;
    const checkpoint = { chainIdentifier, height, hash: hash.toString() };
    if (schedule.domainId !== domainId || !sameCheckpoint(checkpoint, schedule.checkpoint)) {
        throw new Error("Proposer schedule uses a different checkpoint or domain");
    }
    const cursor = { ordinal: start.ordinal, prefixHash: Buffer.from(start.hash.getBytes()).toString("hex"),
        lastGlobalIndex: start.lastGlobalIndex };
    const { epochLength, timeout, permissionlessTimeout, eligibilityChangedAt, submitter } = schedule;
    validateProposerTiming(epochLength, timeout, permissionlessTimeout);
    const members = schedule.members.map((member) => ({ ...member }));
    const head = await readPendingValidityHeadAtCheckpoint(window, witness, readConfirmedReceive);
    const receiveHeights = new Map(head === null ? [] : [[head.ordinal, head.confirmationHeight]]);
    const decision = evaluateRoundRobinProposer({
        domainId, height: BigInt(height), admittedCount: admittedEnd, consumedCount: cursor.ordinal, receiveHeights,
        epochLength, timeout, permissionlessTimeout, eligibilityChangedAt, members,
    }, submitter);
    return { checkpoint, domainId, cursor, submitter, decision };
}

/** Check the proposed gas and byte limits for one complete, bounded pending replay. */
export function auditValidityBudgetTransitionAtCheckpoint(
    window: CheckpointWitnessWindow, proposed: BatchBudgetPolicy, inputs: readonly BudgetInput[],
    witness?: ValidityWitnessBudget,
) {
    const start = window.start.ordinal;
    if (window.replayEnd.ordinal !== window.admittedEnd) throw new Error("Budget transition requires the complete pending replay");
    if (witness !== undefined) requireWitnessByteLimit(witness.maxBytes);
    const gas = auditPendingBatchGas(proposed, start, window.admittedEnd, inputs.length === 0 ? [] : [inputs]);
    const { chainIdentifier, height, hash } = window.checkpoint;
    const checkpoint = { chainIdentifier, height, hash: hash.toString() };
    const record = { checkpoint, domainId: window.domainId, gas };
    if (start === window.admittedEnd) return { ...record, fits: true, witness: null };
    if (witness === undefined) throw new Error("Replay witness required for pending validity records");
    if (witness.source.byteLength > maxWitnessBytes) throw new Error("Oversized source batch witness");
    const sourceSha256 = witnessSourceDigest(witness.source);
    const bytes = auditBatchWitnessBytesAtCheckpoint(
        witness.source, replayCheckpoint(window), witness.maxBytes, witness.decodeDaBundle, 2, inputs,
    );
    return { ...record, fits: gas.fits && bytes.fits, witness: { ...bytes, sourceSha256 } };
}

/** Check a full pending range using bounded witness pages tied to its authenticated tip. */
function auditPagedValidityBudgetTransition(
    window: PagedValidityWindow,
    proposed: BatchBudgetPolicy, budget: Omit<ValidityWitnessBudget, "source">,
    pages: Iterable<PendingValidityWitnessPage>, observeInput?: ObserveWitnessReplayInput,
) {
    const { admittedTip } = window;
    if (admittedTip.ordinal !== window.admittedEnd) throw new Error("Admitted tip does not match the checkpoint range");
    const { maxBytes, decodeDaBundle } = budget;
    requireWitnessByteLimit(maxBytes);
    const anchor = replayCheckpoint(window);
    let start = window.start;
    let preStateRoot = anchor.preStateRoot;
    type WitnessSize = ReturnType<typeof auditBatchWitnessBytesAtCheckpoint>["limitingInput"];
    let limitingInput: WitnessSize | undefined;
    let firstBlocked: WitnessSize | undefined;
    const checkedPages: { start: bigint; end: bigint; sourceSha256: string }[] = [];

    function* checkedInputs() {
        for (const page of pages) {
            const pageInputs = page.inputs;
            const count = pageInputs.length;
            if (count === 0 || count > maxBatchInputs) throw new Error("Unexpected pending page size");
            const ordinal = start.ordinal + BigInt(count);
            if (ordinal > admittedTip.ordinal) throw new Error("Pending witness page exceeds the admitted tip");
            const inputs = pageInputs.map(({ ordinal, kind, authorizedGas }) => ({ ordinal, kind, authorizedGas }));
            const endHash = Buffer.from(page.endHash.getBytes());
            const end = { ordinal, hash: { getBytes: () => endHash } };
            const { source } = page;
            if (source.byteLength > maxWitnessBytes) throw new Error("Oversized source batch witness");
            const sourceSha256 = witnessSourceDigest(source);
            const { bytes, postStateRoot, lastGlobalIndex } = auditBatchWitnessReplayAtCheckpoint(
                source, { ...anchor, preStateRoot, prefix: { nextBatchId: anchor.prefix.nextBatchId, start, end } },
                maxBytes, decodeDaBundle, 2, inputs, observeInput,
            );
            checkedPages.push({ start: bytes.start, end: bytes.end, sourceSha256 });
            if (limitingInput === undefined || bytes.limitingInput.requiredBytes > limitingInput.requiredBytes) {
                limitingInput = bytes.limitingInput;
            }
            firstBlocked ??= bytes.firstBlocked;
            start = { ...end, lastGlobalIndex };
            preStateRoot = postStateRoot;
            yield inputs;
        }
    }

    const gas = auditPendingBatchGas(proposed, start.ordinal, admittedTip.ordinal, checkedInputs());
    if (!Buffer.from(start.hash.getBytes()).equals(admittedTip.hash.getBytes()) ||
        start.lastGlobalIndex !== admittedTip.lastGlobalIndex) {
        throw new Error("Pending witness replay differs from the admitted tip");
    }
    const { chainIdentifier, height, hash } = window.checkpoint;
    const witness = limitingInput === undefined ? null : {
        maxBytes, fits: firstBlocked === undefined, limitingInput, pages: checkedPages,
        ...(firstBlocked === undefined ? {} : { firstBlocked }),
    };
    return { checkpoint: { chainIdentifier, height, hash: hash.toString() }, domainId: window.domainId,
        gas, fits: gas.fits && firstBlocked === undefined, witness };
}

/** Check the gas and witness limits from the consumed cursor through the admitted tip. */
export function auditPagedValidityBudgetTransitionAtCheckpoint(
    window: PagedValidityWindow, proposed: BatchBudgetPolicy, budget: Omit<ValidityWitnessBudget, "source">,
    pages: Iterable<PendingValidityWitnessPage>,
) {
    return auditPagedValidityBudgetTransition(window, proposed, budget, pages);
}

function snapshotBudgetActivationWindow(window: PagedValidityWindow): PagedValidityWindow {
    function copyPrefix(prefix: PagedValidityWindow["start"]) {
        const hash = Buffer.from(prefix.hash.getBytes());
        return { ordinal: prefix.ordinal, lastGlobalIndex: prefix.lastGlobalIndex, hash: { getBytes: () => hash } };
    }
    const genesisHash = Buffer.from(window.genesisHash.getBytes());
    const replayEndHash = Buffer.from(window.replayEnd.hash.getBytes());
    return {
        ...window,
        checkpoint: { ...window.checkpoint, hash: window.checkpoint.hash.toString() },
        genesisHash: { getBytes: () => genesisHash },
        preStateRoot: Buffer.from(window.preStateRoot),
        start: copyPrefix(window.start),
        replayEnd: { ordinal: window.replayEnd.ordinal, hash: { getBytes: () => replayEndHash } },
        admittedTip: copyPrefix(window.admittedTip),
    };
}

/** Return the audited gas policy and witness limit for the same authenticated state transition. */
export function assertPagedValidityBudgetTransitionAtActivation(
    readWindow: () => PagedValidityWindow, proposed: BatchBudgetPolicy,
    budget: Omit<ValidityWitnessBudget, "source">, pages: Iterable<ActivationValidityWitnessPage>,
) {
    const checked = snapshotBudgetActivationWindow(readWindow());
    const candidate = { ...proposed, structuralGas: { ...proposed.structuralGas } };
    const checkedBudget = { ...budget };
    const sameBoundary = (before: PagedValidityWindow["start"], after: PagedValidityWindow["start"]) =>
        before.ordinal === after.ordinal && before.lastGlobalIndex === after.lastGlobalIndex &&
        Buffer.from(before.hash.getBytes()).equals(after.hash.getBytes());
    function* activationPages() {
        for (const page of pages) {
            const { anchor } = page;
            if (!anchor || !sameCheckpoint(checked.checkpoint, anchor.checkpoint) || checked.domainId !== anchor.domainId ||
                !sameBoundary(checked.start, anchor.start) || !sameBoundary(checked.admittedTip, anchor.admittedTip)) {
                throw new Error("Pending witness page uses a different activation checkpoint or queue");
            }
            yield page;
        }
    }
    const result = auditPagedValidityBudgetTransitionAtCheckpoint(checked, candidate, checkedBudget, activationPages());
    const current = readWindow();
    if (!sameCheckpoint(checked.checkpoint, current.checkpoint) || checked.domainId !== current.domainId ||
        checked.admittedEnd !== current.admittedEnd || checked.nextBatchId !== current.nextBatchId ||
        checked.maxBatchGas !== current.maxBatchGas ||
        !Buffer.from(checked.genesisHash.getBytes()).equals(current.genesisHash.getBytes()) ||
        !Buffer.from(checked.preStateRoot).equals(current.preStateRoot) ||
        !sameBoundary(checked.start, current.start) || !sameBoundary(checked.admittedTip, current.admittedTip)) {
        throw new Error("Budget activation requires a new audit for the current checkpoint and queue");
    }
    if (!result.fits) throw new Error("Candidate policy cannot batch the authenticated pending range");
    return { policy: candidate, maxWitnessBytes: checkedBudget.maxBytes, audit: result };
}

/** Quote each pending input independently against one checkpoint's fallback submission capacity. */
export function auditPagedValidityFallbackAtCheckpoint(
    window: PagedValidityWindow, proposed: BatchBudgetPolicy, witness: FallbackWitnessBudget,
    budget: CheckpointValidityCapacityBudget, pages: Iterable<PendingValidityWitnessPage>,
) {
    const funding = fundingAtCheckpoint(window.checkpoint, applyPendingUsage(budget));
    const maxBasePlasma = maximumSubmissionBasePlasma(
        funding.snapshot, funding.workPlasmaBudget, funding.remainingMomentumBasePlasma,
    );
    validityMethodFloor(funding.methodPlasma);
    type Quote = ReturnType<typeof quoteValiditySubmission>;
    type InputShape = { ordinal: bigint; assetFootprint: number; assetFlowCount: number };
    type QuotedInput = InputShape & { quote: Quote };
    const quotes = new Map<number, Quote>();
    let limitingInput: QuotedInput | undefined;
    let limitingDataInput: (InputShape & { dataPlasma: bigint }) | undefined;
    let firstFootprintBlocked: InputShape | undefined;
    let firstBlocked: (InputShape & { reason: "asset-footprint-limit" }) |
        (QuotedInput & { reason: "submission-plasma-limit" }) | undefined;
    const replay = auditPagedValidityBudgetTransition(window, proposed, witness, pages, ({
        ordinal, depositAssetId, executionResult,
    }) => {
        const uses: AssetUse[] = [];
        if (depositAssetId !== undefined) uses.push({ assetId: depositAssetId, hasNonzeroFlow: true });
        for (const message of witness.decodeExecutionResult(executionResult).outbox) {
            if (message.kind === 1) uses.push({
                assetId: Buffer.from(message.assetId.getBytes()).toString("hex"),
                hasNonzeroFlow: message.amount > 0n,
            });
        }
        const assets = new Map<string, boolean>();
        mergeReplayedAssets(assets, uses);
        const assetFlowCount = [...assets.values()].filter(Boolean).length;
        const shape = { ordinal, assetFootprint: assets.size, assetFlowCount };
        if (assets.size > maxAssetFootprint) {
            firstFootprintBlocked ??= shape;
            firstBlocked ??= { ...shape, reason: "asset-footprint-limit" };
            return;
        }
        let quote = quotes.get(assetFlowCount);
        if (quote === undefined) {
            quote = quoteValiditySubmission(assetFlowCount, funding);
            quotes.set(assetFlowCount, quote);
        }
        if (limitingDataInput === undefined || quote.dataPlasma > limitingDataInput.dataPlasma) {
            limitingDataInput = { ...shape, dataPlasma: quote.dataPlasma };
        }
        const priced = { ...shape, quote };
        if (limitingInput === undefined || quote.basePlasma > limitingInput.quote.basePlasma) limitingInput = priced;
        if (quote.status === "over-budget") firstBlocked ??= { ...priced, reason: "submission-plasma-limit" };
    });
    const hasFeasiblePrice = firstFootprintBlocked === undefined && limitingDataInput !== undefined &&
        limitingDataInput.dataPlasma <= maxBasePlasma;
    const fundingRequirements = limitingInput && firstFootprintBlocked === undefined
        ? validityFallbackFundingRequirements(limitingInput.ordinal, limitingInput.quote.basePlasma, funding, budget.unconfirmedFusionSpent)
        : undefined;
    const submission = {
        checked: replay.gas.checked, maxBasePlasma, methodPlasma: funding.methodPlasma, fits: firstBlocked === undefined,
        dataFloor: {
            ...(limitingDataInput === undefined ? {} : { limitingInput: limitingDataInput }),
            ...(firstFootprintBlocked === undefined ? {} : { firstFootprintBlocked }),
            ...(hasFeasiblePrice ? { maximumMethodPlasma: maxBasePlasma } : {}),
        },
        ...(fundingRequirements === undefined ? {} : { fundingRequirements }),
        ...(limitingInput === undefined ? {} : { limitingInput }),
        ...(firstBlocked === undefined ? {} : { firstBlocked }),
    };
    const blockers = [
        replay.gas.firstBlocked && { ordinal: replay.gas.firstBlocked.ordinal, reason: "input-over-budget" as const },
        replay.witness?.firstBlocked && {
            ordinal: replay.witness.firstBlocked.ordinal, reason: "witness-byte-limit" as const,
        },
        firstBlocked,
    ].filter((entry) => entry !== undefined);
    const earliest = blockers.reduce<bigint | undefined>(
        (ordinal, entry) => ordinal === undefined || entry.ordinal < ordinal ? entry.ordinal : ordinal, undefined,
    );
    return {
        ...replay, fits: replay.fits && submission.fits, submission,
        ...(earliest === undefined ? {} : {
            firstBlocked: {
                ordinal: earliest, reasons: blockers.filter((entry) => entry.ordinal === earliest).map(({ reason }) => reason),
            },
        }),
    };
}

function validityFallbackFundingRequirements(
    ordinal: bigint, basePlasma: bigint, funding: ValiditySubmissionBudget, unconfirmedFusionSpent: bigint,
) {
    const requirements = { ordinal, minimumRemainingMomentumBasePlasma: basePlasma };
    // Report the nominal momentum requirement separately from the two payment thresholds.
    const thresholds = minimumSubmissionResources(basePlasma, funding.snapshot, funding.workPlasmaBudget);
    if (thresholds.status !== "thresholds") return { ...requirements, status: thresholds.status };
    const { minimumAvailableFusionPlasma, minimumWorkPlasma } = thresholds;
    const { maxFusionPlasma } = submissionPrices(funding.snapshot);
    const minimumConfirmedFusionPlasma = minimumAvailableFusionPlasma === null
        ? null : minimumAvailableFusionPlasma + unconfirmedFusionSpent;
    return {
        ...requirements, status: thresholds.status, minimumWorkPlasma,
        minimumConfirmedFusionPlasma: minimumConfirmedFusionPlasma !== null && minimumConfirmedFusionPlasma <= maxFusionPlasma
            ? minimumConfirmedFusionPlasma : null,
    };
}

/** Use the authenticated pricing and cursor of one checkpoint for a candidate prefix. */
export function selectValidityBatchPrefixAtCheckpoint(
    window: CheckpointPlanningWindow | CheckpointWitnessWindow, metering: Omit<BatchBudgetPolicy, "maxBatchGas">,
    budget: CheckpointValiditySubmissionBudget, inputs: readonly ReplayedBudgetInput[], witness?: ValidityWitnessBudget,
) {
    const policy = { ...metering, maxBatchGas: window.maxBatchGas };
    const funding = fundingAtCheckpoint(window.checkpoint, budget);
    const start = window.start.ordinal;
    const plan = selectValidityBatchPrefix(policy, funding, start, window.admittedEnd, inputs);
    if (witness === undefined || plan.accepted === 0) return plan;

    if (!("replayEnd" in window) || window.replayEnd.ordinal !== start + BigInt(inputs.length)) {
        throw new Error("Witness sizing requires the authenticated replay window");
    }
    const boundary = replayCheckpoint(window);
    let measured: ReturnType<typeof measureBatchWitnessPrefixAtCheckpoint>;
    try {
        measured = measureBatchWitnessPrefixAtCheckpoint(
            witness.source, boundary, plan.end, witness.maxBytes, witness.decodeDaBundle, inputs,
        );
    } catch (error) {
        if (!(error instanceof FirstInputWitnessTooLarge)) throw error;
        return {
            ...selectValidityBatchPrefix(policy, funding, start, start, []),
            stopReason: "witness-byte-limit" as const,
            blockedWitness: { requiredBytes: error.requiredBytes, maxBytes: witness.maxBytes },
        };
    }
    const { end, witnessBytes } = measured;
    const { chainIdentifier, height, hash } = window.checkpoint;
    const witnessContext = {
        momentum: { chainIdentifier, height, hash: hash.toString() },
        domainId: window.domainId,
        sourceSha256: witnessSourceDigest(witness.source),
    };
    if (end === plan.end) return { ...plan, witnessBytes, witnessContext };
    return {
        ...selectValidityBatchPrefix(policy, funding, start, end, inputs.slice(0, Number(end - start))),
        witnessBytes, witnessContext,
        stopReason: "witness-byte-limit" as const,
    };
}

/** Encode the measured range after the SDK has opened it at the planning momentum. */
export function preparePlannedValidityBatchWitness(
    plan: WitnessSizedValidityPlan,
    selection: { readonly momentum: CheckpointIdentity; readonly checkpoint: SettlementBatchCheckpoint },
    witness: Pick<ValidityWitnessBudget, "source" | "decodeDaBundle">,
) {
    const { momentum, checkpoint } = selection;
    if (!sameCheckpoint(plan.witnessContext.momentum, momentum)) {
        throw new Error("Selected validity prefix uses a different planning checkpoint");
    }
    if (checkpoint.domainId !== plan.witnessContext.domainId ||
        checkpoint.prefix.start.ordinal !== plan.start || checkpoint.prefix.end.ordinal !== plan.end) {
        throw new Error("Selected validity prefix differs from the measured domain or range");
    }
    if (witnessSourceDigest(witness.source) !== plan.witnessContext.sourceSha256) {
        throw new Error("Witness source differs from the measured plan");
    }
    if (plan.submission === null) throw new Error("A measured nonempty plan requires a submission estimate");
    const prepared = prepareBatchWitnessAtCheckpoint(witness.source, checkpoint, witness.decodeDaBundle, 2, plan.witnessBytes);
    if (prepared.witness.length !== plan.witnessBytes) throw new Error("Encoded witness length differs from the measured plan");
    if (prepared.totalBatchGas !== plan.authorizedGas) throw new Error("Encoded witness gas differs from the measured plan");
    return { ...prepared, plannedAssetFlowIds: [...plan.submission.assetFlowIds] };
}

/** Apply the caller's pending usage to the confirmed fusion and momentum cap at the checkpoint. */
export function selectValidityBatchPrefixWithConfirmedCapacity(
    window: CheckpointPlanningWindow | CheckpointWitnessWindow, metering: Omit<BatchBudgetPolicy, "maxBatchGas">,
    budget: CheckpointValidityCapacityBudget, inputs: readonly ReplayedBudgetInput[], witness?: ValidityWitnessBudget,
) {
    return selectValidityBatchPrefixAtCheckpoint(window, metering, applyPendingUsage(budget), inputs, witness);
}

/** Quote one fixed claim width without changing its already prepared range. */
export function quoteValiditySubmissionAtCheckpoint(
    checkpoint: CheckpointIdentity, assetFlowCount: number, budget: CheckpointValidityCapacityBudget,
) {
    return quoteValiditySubmission(assetFlowCount, fundingAtCheckpoint(checkpoint, applyPendingUsage(budget)));
}

/** Quote independent claims in order against one submitter's shared budget. */
export function quoteValiditySubmissionSequenceAtCheckpoint(
    checkpoint: CheckpointIdentity, assetFlowCounts: readonly number[], budget: CheckpointValidityCapacityBudget,
    totalWorkPlasmaBudget: bigint,
) {
    requireTotalWorkBudget(totalWorkPlasmaBudget);
    const funding = fundingAtCheckpoint(checkpoint, applyPendingUsage(budget));
    return quoteValiditySubmissionSequence(assetFlowCounts, funding, totalWorkPlasmaBudget);
}

/** Find the largest proposed method floor that keeps an ordered sequence within one checkpoint budget. */
export function maximumValiditySequenceMethodPlasmaAtCheckpoint(
    checkpoint: CheckpointIdentity, assetFlowCounts: readonly number[],
    budget: Omit<CheckpointValidityCapacityBudget, "methodPlasma">, totalWorkPlasmaBudget: bigint,
) {
    requireTotalWorkBudget(totalWorkPlasmaBudget);
    const funding = fundingAtCheckpoint(checkpoint, applyPendingUsage({ ...budget, methodPlasma: null }));
    return maximumValiditySequenceMethodPlasma(assetFlowCounts, funding, totalWorkPlasmaBudget);
}

function maximumValiditySequenceMethodPlasma(
    assetFlowCounts: readonly number[], funding: ValiditySubmissionBudget, totalWorkPlasmaBudget: bigint,
) {
    const dataFloorQuote = quoteValiditySubmissionSequence(assetFlowCounts, funding, totalWorkPlasmaBudget);
    if (assetFlowCounts.length === 0) return { status: "empty-sequence" as const, dataFloorQuote };
    if (dataFloorQuote.blocked !== null) return { status: "data-floor-over-budget" as const, dataFloorQuote };

    const quoteAt = (methodPlasma: bigint) =>
        quoteValiditySubmissionSequence(assetFlowCounts, { ...funding, methodPlasma }, totalWorkPlasmaBudget);
    const allowedWork = totalWorkPlasmaBudget < funding.workPlasmaBudget ? totalWorkPlasmaBudget : funding.workPlasmaBudget;
    let upper = maximumSubmissionBasePlasma(funding.snapshot, allowedWork, funding.remainingMomentumBasePlasma);
    if (funding.remainingMomentumBasePlasma !== undefined) {
        const share = funding.remainingMomentumBasePlasma / BigInt(assetFlowCounts.length);
        if (share < upper) upper = share;
    }

    // A lower method floor cannot increase any call's base charge or reduce the remaining shared budget.
    let lower = 0n;
    while (lower < upper) {
        const middle = (lower + upper + 1n) / 2n;
        if (quoteAt(middle).blocked === null) lower = middle;
        else upper = middle - 1n;
    }
    return { status: "method-price-ceiling" as const, maximumMethodPlasma: lower, sequence: quoteAt(lower) };
}

/** Project new prices if the already selected user blocks and this entire ordered quote form the momentum. */
export function projectValiditySequencePriceUpdateAtCheckpoint(
    checkpoint: CheckpointIdentity, assetFlowCounts: readonly number[], budget: CheckpointValidityCapacityBudget,
    totalWorkPlasmaBudget: bigint, configuration: CheckpointPlasmaConfiguration,
    selected: MomentumBasePlasmaUsage,
) {
    requirePlasmaConfigurationAtCheckpoint(checkpoint, budget, configuration);
    if (typeof selected.fusion !== "bigint" || typeof selected.work !== "bigint" ||
        selected.fusion < 0n || selected.work < 0n || selected.fusion + selected.work !== budget.momentumBasePlasmaUsed) {
        throw new RangeError("Plasma split differs from selected momentum usage");
    }
    requireTotalWorkBudget(totalWorkPlasmaBudget);
    const funding = fundingAtCheckpoint(checkpoint, applyPendingUsage(budget));
    const quote = quoteValiditySubmissionSequence(assetFlowCounts, funding, totalWorkPlasmaBudget);
    if (quote.blocked !== null) return { quote, projection: null };

    let fusion = selected.fusion;
    let work = selected.work;
    for (const claim of quote.accepted) {
        const split = splitDynamicMomentumBasePlasma(
            claim.basePlasma, claim.fusedPlasma, claim.resourceQuote.workPlasma, funding.snapshot,
        );
        fusion += split.fusion;
        work += split.work;
    }
    const usage = { fusion, work };
    return { quote, projection: { usage, prices: projectDynamicPlasmaPrices(funding.snapshot, configuration, usage) } };
}

/** Requote a fixed sequence at the independent price bounds for one intervening momentum. */
export function quoteValiditySequencePriceBoundsAtCheckpoint(
    checkpoint: CheckpointIdentity, assetFlowCounts: readonly number[], budget: CheckpointValidityCapacityBudget,
    totalWorkPlasmaBudget: bigint, configuration: CheckpointPlasmaConfiguration,
) {
    requirePlasmaConfigurationAtCheckpoint(checkpoint, budget, configuration);
    requireTotalWorkBudget(totalWorkPlasmaBudget);
    const funding = fundingAtCheckpoint(checkpoint, applyPendingUsage(budget));
    const prices = validitySequencePriceBounds(funding.snapshot, configuration);
    const lower = quoteValiditySequenceAtPrices(assetFlowCounts, funding, totalWorkPlasmaBudget, prices.lower);
    const upper = quoteValiditySequenceAtPrices(assetFlowCounts, funding, totalWorkPlasmaBudget, prices.upper);
    if (lower.quote.blocked !== null) return { status: "over-budget-at-lower-bound" as const, lower, upper };
    if (upper.quote.blocked !== null) return { status: "requires-price-recheck" as const, lower, upper };
    return { status: "fits-upper-bound" as const, lower, upper };
}

/** Compare the current method ceiling with the independent price bounds for one priced child. */
export function boundValiditySequenceMethodPlasmaAfterPriceUpdateAtCheckpoint(
    checkpoint: CheckpointIdentity, assetFlowCounts: readonly number[],
    budget: Omit<CheckpointValidityCapacityBudget, "methodPlasma">, totalWorkPlasmaBudget: bigint,
    configuration: CheckpointPlasmaConfiguration,
) {
    requirePlasmaConfigurationAtCheckpoint(checkpoint, budget, configuration);
    requireTotalWorkBudget(totalWorkPlasmaBudget);
    const funding = fundingAtCheckpoint(checkpoint, applyPendingUsage({ ...budget, methodPlasma: null }));
    const prices = validitySequencePriceBounds(funding.snapshot, configuration);
    return {
        current: maximumValiditySequenceMethodPlasma(assetFlowCounts, funding, totalWorkPlasmaBudget),
        lowerPrices: { prices: prices.lower, ceiling: maximumValiditySequenceMethodPlasma(
            assetFlowCounts, validityFundingAtPrices(funding, prices.lower), totalWorkPlasmaBudget,
        ) },
        upperPrices: { prices: prices.upper, ceiling: maximumValiditySequenceMethodPlasma(
            assetFlowCounts, validityFundingAtPrices(funding, prices.upper), totalWorkPlasmaBudget,
        ) },
    };
}

function validitySequencePriceBounds(snapshot: SubmissionSnapshot, configuration: CheckpointPlasmaConfiguration) {
    const cap = configuration.maxBasePlasmaInMomentum;
    const allFusion = projectDynamicPlasmaPrices(snapshot, configuration, { fusion: cap, work: 0n });
    const allWork = projectDynamicPlasmaPrices(snapshot, configuration, { fusion: 0n, work: cap });
    return {
        lower: { nextFusionPrice: allWork.nextFusionPrice, nextWorkPrice: allFusion.nextWorkPrice },
        upper: { nextFusionPrice: allFusion.nextFusionPrice, nextWorkPrice: allWork.nextWorkPrice },
    };
}

/** Check one-step price scenarios under the joint nominal cap with a bound on interval checks. */
export function assessValiditySequencePriceScenariosAtCheckpoint(
    checkpoint: CheckpointIdentity, assetFlowCounts: readonly number[], budget: CheckpointValidityCapacityBudget,
    totalWorkPlasmaBudget: bigint, configuration: CheckpointPlasmaConfiguration, maxIntervals: number,
) {
    requirePriceScenarioIntervalLimit(maxIntervals);
    requirePlasmaConfigurationAtCheckpoint(checkpoint, budget, configuration);
    requireTotalWorkBudget(totalWorkPlasmaBudget);
    const funding = fundingAtCheckpoint(checkpoint, applyPendingUsage(budget));
    return assessValiditySequencePriceScenarios(assetFlowCounts, funding, totalWorkPlasmaBudget, configuration, maxIntervals);
}

/** Find the uniform method ceiling across compatible prices, using one shared interval budget. */
export function assessValiditySequenceMethodPlasmaAfterPriceUpdateAtCheckpoint(
    checkpoint: CheckpointIdentity, assetFlowCounts: readonly number[],
    budget: Omit<CheckpointValidityCapacityBudget, "methodPlasma">, totalWorkPlasmaBudget: bigint,
    configuration: CheckpointPlasmaConfiguration, maxIntervals: number,
) {
    requirePriceScenarioIntervalLimit(maxIntervals);
    requirePlasmaConfigurationAtCheckpoint(checkpoint, budget, configuration);
    requireTotalWorkBudget(totalWorkPlasmaBudget);
    const funding = fundingAtCheckpoint(checkpoint, applyPendingUsage({ ...budget, methodPlasma: null }));
    const prices = validitySequencePriceBounds(funding.snapshot, configuration);
    const ceilingAt = (pair: typeof prices.lower) => maximumValiditySequenceMethodPlasma(
        assetFlowCounts, validityFundingAtPrices(funding, pair), totalWorkPlasmaBudget,
    );
    const optimistic = ceilingAt(prices.lower);
    if (optimistic.status === "empty-sequence") return { status: "empty-sequence" as const, intervalsChecked: 0 };
    if (optimistic.status === "data-floor-over-budget") {
        const scenario = { usage: { fusion: 0n, work: 0n }, prices: prices.lower, quote: optimistic.dataFloorQuote };
        return { status: "data-floor-over-budget" as const, intervalsChecked: 0, scenario };
    }

    const minimumDataPlasma = optimistic.sequence.accepted.reduce(
        (minimum, { dataPlasma }) => dataPlasma < minimum ? dataPlasma : minimum, optimistic.maximumMethodPlasma,
    );
    const conservative = ceilingAt(prices.upper);
    let lower = conservative.status === "method-price-ceiling" ? conservative.maximumMethodPlasma : null;
    let upper = optimistic.maximumMethodPlasma;
    let intervalsChecked = 0;
    while (lower !== upper && intervalsChecked < maxIntervals) {
        // At the least data floor every claim has the same charge as a data-only quote.
        const methodPlasma = lower === null ? minimumDataPlasma : (lower + upper + 1n) / 2n;
        const trial = assessValiditySequencePriceScenarios(
            assetFlowCounts, { ...funding, methodPlasma }, totalWorkPlasmaBudget,
            configuration, maxIntervals - intervalsChecked,
        );
        intervalsChecked += trial.intervalsChecked;
        if (trial.status === "interval-limit") break;
        if (trial.status === "fits-all-usage-splits") {
            lower = methodPlasma;
        } else {
            const witness = ceilingAt(trial.scenario.prices);
            if (witness.status === "data-floor-over-budget") {
                return {
                    status: "data-floor-over-budget" as const, intervalsChecked,
                    scenario: { ...trial.scenario, quote: witness.dataFloorQuote },
                };
            }
            if (witness.status !== "method-price-ceiling") throw new Error("Expected a nonempty validity sequence");
            upper = witness.maximumMethodPlasma;
        }
    }
    if (lower === upper) return { status: "method-price-ceiling" as const, maximumMethodPlasma: upper, intervalsChecked };
    return {
        status: "interval-limit" as const, intervalsChecked, guaranteedMethodPlasma: lower, maximumPossibleMethodPlasma: upper,
    };
}

/** Find the minimum total work budget for a fixed claim sequence across compatible prices. */
export function minimumValiditySequenceWorkAfterPriceUpdateAtCheckpoint(
    checkpoint: CheckpointIdentity, assetFlowCounts: readonly number[], budget: CheckpointValidityCapacityBudget,
    configuration: CheckpointPlasmaConfiguration, maxIntervals: number,
) {
    requirePriceScenarioIntervalLimit(maxIntervals);
    requirePlasmaConfigurationAtCheckpoint(checkpoint, budget, configuration);
    const funding = fundingAtCheckpoint(checkpoint, applyPendingUsage(budget));
    requireTotalWorkBudget(funding.workPlasmaBudget);
    const maximumWork = funding.workPlasmaBudget * BigInt(assetFlowCounts.length);
    const prices = validitySequencePriceBounds(funding.snapshot, configuration);
    const quoteAt = (pair: typeof prices.lower) =>
        quoteValiditySequenceAtPrices(assetFlowCounts, funding, maximumWork, pair).quote;
    const optimistic = quoteAt(prices.lower);
    if (optimistic.blocked !== null) {
        const scenario = { usage: { fusion: 0n, work: 0n }, prices: prices.lower, quote: optimistic };
        return { status: "sequence-over-budget" as const, intervalsChecked: 0, scenario };
    }
    const pessimistic = quoteAt(prices.upper);
    const used = (quote: ReturnType<typeof quoteAt>) => maximumWork - quote.remaining.workPlasma;
    let lower = used(optimistic);
    const upper = pessimistic.blocked === null ? used(pessimistic) : null;
    if (lower === upper) {
        return { status: "minimum-work-budget" as const, minimumTotalWorkPlasma: lower, intervalsChecked: 0 };
    }
    const result = scanValidityPriceIntervals(funding.snapshot, configuration, maxIntervals,
        (pair) => {
            const quote = quoteAt(pair);
            return quote.blocked === null && used(quote) <= lower;
        },
        (pair) => {
            const quote = quoteAt(pair);
            if (quote.blocked !== null) return quote;
            const required = used(quote);
            if (required > lower) lower = required;
            return null;
        },
    );
    if (result.status === "over-budget-scenario") {
        return { ...result, status: "sequence-over-budget" as const };
    }
    if (result.status === "fits-all-usage-splits") {
        return { status: "minimum-work-budget" as const, minimumTotalWorkPlasma: lower, intervalsChecked: result.intervalsChecked };
    }
    return {
        ...result, minimumPossibleTotalWorkPlasma: lower, guaranteedTotalWorkPlasma: upper,
    };
}

function requirePriceScenarioIntervalLimit(maxIntervals: number) {
    if (!Number.isSafeInteger(maxIntervals) || maxIntervals < 1) throw new RangeError("Invalid price scenario interval limit");
}

function assessValiditySequencePriceScenarios(
    assetFlowCounts: readonly number[], funding: ValiditySubmissionBudget, totalWorkPlasmaBudget: bigint,
    configuration: CheckpointPlasmaConfiguration, maxIntervals: number,
) {
    const quoteAt = (prices: ReturnType<typeof projectDynamicPlasmaPrices>) =>
        quoteValiditySequenceAtPrices(assetFlowCounts, funding, totalWorkPlasmaBudget, prices).quote;
    return scanValidityPriceIntervals(funding.snapshot, configuration, maxIntervals,
        (prices) => quoteAt(prices).blocked === null,
        (prices) => {
            const quote = quoteAt(prices);
            return quote.blocked === null ? null : quote;
        },
    );
}

function scanValidityPriceIntervals(
    snapshot: SubmissionSnapshot, configuration: CheckpointPlasmaConfiguration, maxIntervals: number,
    covers: (prices: ReturnType<typeof projectDynamicPlasmaPrices>) => boolean,
    check: (prices: ReturnType<typeof projectDynamicPlasmaPrices>) => ReturnType<typeof quoteValiditySubmissionSequence> | null,
) {
    const cap = configuration.maxBasePlasmaInMomentum;
    const project = (fusion: bigint) => {
        const usage = { fusion, work: cap - fusion };
        return { usage, prices: projectDynamicPlasmaPrices(snapshot, configuration, usage) };
    };

    // Every split below the cap is dominated by a split at the cap with the same fusion usage.
    const pending = [{ start: 0n, end: cap }];
    let intervalsChecked = 0;
    while (pending.length !== 0 && intervalsChecked < maxIntervals) {
        const { start, end } = pending.pop()!;
        intervalsChecked++;
        const first = project(start);
        const last = start === end ? first : project(end);
        const upper = { nextFusionPrice: last.prices.nextFusionPrice, nextWorkPrice: first.prices.nextWorkPrice };
        if (covers(upper)) continue;

        for (const endpoint of start === end ? [first] : [first, last]) {
            const quote = check(endpoint.prices);
            if (quote !== null) {
                return { status: "over-budget-scenario" as const, intervalsChecked, scenario: { ...endpoint, quote } };
            }
        }
        // Both endpoints fit. Split only the still unclassified interior.
        if (end - start <= 1n) continue;
        const middle = (start + end) / 2n;
        if (middle + 1n < end) pending.push({ start: middle + 1n, end: end - 1n });
        pending.push({ start: start + 1n, end: middle });
    }
    if (pending.length !== 0) return { status: "interval-limit" as const, intervalsChecked };
    return { status: "fits-all-usage-splits" as const, intervalsChecked };
}

function quoteValiditySequenceAtPrices(
    assetFlowCounts: readonly number[], funding: ValiditySubmissionBudget,
    totalWorkPlasmaBudget: bigint, prices: ReturnType<typeof projectDynamicPlasmaPrices>,
) {
    const quote = quoteValiditySubmissionSequence(
        assetFlowCounts, validityFundingAtPrices(funding, prices), totalWorkPlasmaBudget,
    );
    return { prices, quote };
}

function validityFundingAtPrices(funding: ValiditySubmissionBudget, prices: ReturnType<typeof projectDynamicPlasmaPrices>) {
    const { snapshot } = funding;
    // A price scenario holds capacity and selected usage fixed and models a priced child.
    const frontier = { version: Math.max(2, snapshot.frontier.version), ...prices };
    return { ...funding, snapshot: { ...snapshot, frontier } };
}

function requirePlasmaConfigurationAtCheckpoint(
    checkpoint: CheckpointIdentity, budget: Pick<CheckpointValidityCapacityBudget, "capacity">,
    configuration: CheckpointPlasmaConfiguration,
): void {
    if (!sameCheckpoint(checkpoint, configuration.checkpoint)) throw new Error("Plasma configuration uses different checkpoints");
    if (configuration.maxBasePlasmaInMomentum !== budget.capacity.maxBasePlasmaInMomentum) {
        throw new Error("Plasma configuration differs from the quote momentum cap");
    }
}

/** Find the minimum fusion capacity for the ordered quote with fixed work and momentum budgets. */
export function minimumValiditySequenceFusionAtCheckpoint(
    checkpoint: CheckpointIdentity, assetFlowCounts: readonly number[], budget: CheckpointValidityCapacityBudget,
    totalWorkPlasmaBudget: bigint,
) {
    requireTotalWorkBudget(totalWorkPlasmaBudget);
    const funding = fundingAtCheckpoint(checkpoint, applyPendingUsage(budget));
    const { snapshot } = funding;
    const maxAvailableFusionPlasma = submissionPrices(snapshot).maxFusionPlasma - budget.unconfirmedFusionSpent;
    const quoteAt = (availablePlasma: bigint) => quoteValiditySubmissionSequence(assetFlowCounts,
        { ...funding, snapshot: { ...snapshot, availablePlasma } }, totalWorkPlasmaBudget);
    const maximum = quoteAt(maxAvailableFusionPlasma);
    if (maximum.blocked !== null) {
        return { status: "over-budget" as const, maxAvailableFusionPlasma, blocked: maximum.blocked };
    }

    // More starting fusion can only lower each claim's work requirement under the fixed payment order.
    let lower = 0n;
    let upper = maxAvailableFusionPlasma;
    while (lower < upper) {
        const middle = (lower + upper) / 2n;
        if (quoteAt(middle).blocked === null) upper = middle;
        else lower = middle + 1n;
    }
    const minimumConfirmedFusionPlasma = lower + budget.unconfirmedFusionSpent;
    const confirmed = budget.capacity.confirmedFusionPlasma;
    return {
        status: funding.methodPlasma === null ? "data-floor-only" as const : "within-budget" as const,
        minimumAvailableFusionPlasma: lower, minimumConfirmedFusionPlasma,
        additionalConfirmedFusionPlasma: minimumConfirmedFusionPlasma > confirmed ? minimumConfirmedFusionPlasma - confirmed : 0n,
        sequence: lower === maxAvailableFusionPlasma ? maximum : quoteAt(lower),
    };
}

/** Estimate one additional Fuse and reprice the sequence with that projected confirmed capacity. */
export function quoteValiditySequenceCollateralAtCheckpoint(
    checkpoint: CheckpointIdentity, assetFlowCounts: readonly number[], budget: CheckpointValidityCapacityBudget,
    totalWorkPlasmaBudget: bigint,
) {
    const minimum = minimumValiditySequenceFusionAtCheckpoint(checkpoint, assetFlowCounts, budget, totalWorkPlasmaBudget);
    if (minimum.status === "over-budget") return minimum;

    const { capacity } = budget;
    const collateral = quoteAdditionalFusionCollateral(
        { ...capacity, availablePlasma: capacity.confirmedFusionPlasma }, minimum.minimumConfirmedFusionPlasma,
    );
    const projectedSequence = quoteValiditySubmissionSequenceAtCheckpoint(checkpoint, assetFlowCounts, {
        ...budget, capacity: { ...capacity, confirmedFusionPlasma: collateral.projectedConfirmedFusionPlasma },
    }, totalWorkPlasmaBudget);
    return { ...minimum, collateral, projectedSequence };
}

/** Price the initial Fuse send from the payer's capacity before the additional fusion is credited. */
export function quoteFuseSendAtCheckpoint(checkpoint: CheckpointIdentity, payer: CollateralPayerBudget) {
    const { snapshot, workPlasmaBudget, remainingMomentumBasePlasma } = collateralFundingAtCheckpoint(checkpoint, payer);
    return quoteFuseSend(snapshot, workPlasmaBudget, remainingMomentumBasePlasma);
}

/** Price the owner's CancelFuse and check maturity at the supplied checkpoint. */
export function quoteCancelFuseAtCheckpoint(
    checkpoint: CheckpointIdentity, owner: CollateralPayerBudget, expirationHeight: bigint,
) {
    if (typeof expirationHeight !== "bigint" || expirationHeight < 0n || expirationHeight > maxU64) {
        throw new RangeError("Invalid fusion expiration height");
    }
    if (!Number.isSafeInteger(checkpoint.height) || checkpoint.height < 1) throw new RangeError("Invalid checkpoint height");
    const { snapshot, workPlasmaBudget, remainingMomentumBasePlasma } = collateralFundingAtCheckpoint(checkpoint, owner);
    return {
        ...quoteCancelFuseSend(snapshot, workPlasmaBudget, remainingMomentumBasePlasma),
        expirationHeight, matureAtCheckpoint: BigInt(checkpoint.height) >= expirationHeight,
    };
}

/** Quote a proved fusion entry using the confirmed capacity of its owner at the same checkpoint. */
export function quoteCancelFuseForEntry(
    entry: {
        readonly checkpoint: CheckpointIdentity;
        readonly owner: { toString(): string };
        readonly id: { toString(): string };
        readonly expirationHeight: bigint;
    },
    payer: CollateralPayerBudget & { readonly capacity: { readonly beneficiary: { toString(): string } } },
) {
    const owner = entry.owner.toString();
    if (owner !== payer.capacity.beneficiary.toString()) {
        throw new Error("Plasma capacity must belong to the fusion owner");
    }
    return {
        ...quoteCancelFuseAtCheckpoint(entry.checkpoint, payer, entry.expirationHeight),
        owner, fusionId: entry.id.toString(),
    };
}

/** Price the owner's user receive once the contract refund is available. */
export function quoteFusionRefundReceiveAtCheckpoint(checkpoint: CheckpointIdentity, owner: CollateralPayerBudget) {
    const { snapshot, workPlasmaBudget, remainingMomentumBasePlasma } = collateralFundingAtCheckpoint(checkpoint, owner);
    return quoteFusionRefundReceive(snapshot, workPlasmaBudget, remainingMomentumBasePlasma);
}

function collateralFundingAtCheckpoint(checkpoint: CheckpointIdentity, payer: CollateralPayerBudget) {
    return fundingAtCheckpoint(checkpoint, applyPendingUsage({ ...payer, methodPlasma: null }));
}

function requireTotalWorkBudget(totalWorkPlasmaBudget: bigint): void {
    if (typeof totalWorkPlasmaBudget !== "bigint" || totalWorkPlasmaBudget < 0n) {
        throw new RangeError("Invalid total work plasma budget");
    }
}

function quoteValiditySubmissionSequence(
    assetFlowCounts: readonly number[], funding: ValiditySubmissionBudget, totalWorkPlasmaBudget: bigint,
) {
    const { snapshot, workPlasmaBudget, remainingMomentumBasePlasma } = funding;
    maximumSubmissionBasePlasma(snapshot, workPlasmaBudget, remainingMomentumBasePlasma);
    const remaining = {
        availablePlasma: snapshot.availablePlasma,
        workPlasma: totalWorkPlasmaBudget,
        momentumBasePlasma: remainingMomentumBasePlasma,
    };
    const accepted = [];
    for (const [index, assetFlowCount] of assetFlowCounts.entries()) {
        const quote = quoteValiditySubmission(assetFlowCount, {
            ...funding,
            snapshot: { ...snapshot, availablePlasma: remaining.availablePlasma },
            workPlasmaBudget: remaining.workPlasma < workPlasmaBudget ? remaining.workPlasma : workPlasmaBudget,
            remainingMomentumBasePlasma: remaining.momentumBasePlasma,
        });
        if (quote.status === "over-budget") return { accepted, blocked: { index, assetFlowCount, quote }, remaining };
        const { fusionOnlyPlasma, workPlasma } = quote.resourceQuote;
        const fusedPlasma = remaining.availablePlasma < fusionOnlyPlasma ? remaining.availablePlasma : fusionOnlyPlasma;
        accepted.push({ ...quote, assetFlowCount, fusedPlasma });
        remaining.availablePlasma -= fusedPlasma;
        remaining.workPlasma -= workPlasma;
        if (remaining.momentumBasePlasma !== undefined) remaining.momentumBasePlasma -= quote.basePlasma;
    }
    return { accepted, blocked: null, remaining };
}

function quoteValiditySubmission(assetFlowCount: number, budget: ValiditySubmissionBudget) {
    const { snapshot, workPlasmaBudget, remainingMomentumBasePlasma, methodPlasma } = budget;
    const maxBasePlasma = maximumSubmissionBasePlasma(snapshot, workPlasmaBudget, remainingMomentumBasePlasma);
    const size = sizeSubmitValidityBatch(assetFlowCount);
    const methodFloor = validityMethodFloor(methodPlasma);
    const basePlasma = size.dataPlasma > methodFloor ? size.dataPlasma : methodFloor;
    const estimate = { ...size, basePlasma, maxBasePlasma, methodPlasma };
    if (basePlasma > maxBasePlasma) {
        return { ...estimate, status: "over-budget" as const,
            thresholds: minimumSubmissionResources(basePlasma, snapshot, workPlasmaBudget, remainingMomentumBasePlasma) };
    }
    return { ...estimate, status: methodPlasma === null ? "data-floor-only" as const : "within-budget" as const,
        resourceQuote: quoteSubmissionResources(basePlasma, snapshot) };
}

function fundingAtCheckpoint(expected: CheckpointIdentity, budget: CheckpointValiditySubmissionBudget): ValiditySubmissionBudget {
    const { pricing, availablePlasma, ...limits } = budget;
    if (!sameCheckpoint(expected, pricing.checkpoint)) {
        throw new Error("Plasma pricing and Settlement state use different checkpoints");
    }
    return { ...limits, snapshot: { availablePlasma, sporkEnforced: pricing.sporkEnforced, frontier: pricing.frontier } };
}

function sameCheckpoint(expected: CheckpointIdentity, observed: CheckpointIdentity): boolean {
    return expected.chainIdentifier === observed.chainIdentifier && expected.height === observed.height &&
        expected.hash.toString() === observed.hash.toString();
}

function applyPendingUsage(budget: CheckpointValidityCapacityBudget): CheckpointValiditySubmissionBudget {
    const { capacity, unconfirmedFusionSpent, momentumBasePlasmaUsed, ...limits } = budget;
    const { confirmedFusionPlasma, maxBasePlasmaInMomentum } = capacity;
    const remaining = remainingSubmissionCapacity(
        { ...capacity, availablePlasma: confirmedFusionPlasma }, maxBasePlasmaInMomentum,
        unconfirmedFusionSpent, momentumBasePlasmaUsed,
    );
    return { ...limits, pricing: capacity, ...remaining };
}

function validityMethodFloor(methodPlasma: bigint | null): bigint {
    const floor = methodPlasma === null ? 0n : methodPlasma;
    if (typeof floor !== "bigint" || floor < 0n || floor > maxU64) throw new RangeError("Invalid validity method plasma");
    return floor;
}

function mergeReplayedAssets(assets: Map<string, boolean>, uses: readonly AssetUse[]): void {
    if (!Array.isArray(uses) || uses.length > maxAssetUsesPerInput) throw new Error("Invalid replayed asset usage");
    for (const { assetId, hasNonzeroFlow } of uses) {
        if (typeof assetId !== "string" || assetId.length !== 64 || !assetId.startsWith(assetPadding) ||
            /[^0-9a-f]/.test(assetId) || typeof hasNonzeroFlow !== "boolean") {
            throw new Error("Invalid replayed asset usage");
        }
        assets.set(assetId, assets.get(assetId) === true || hasNonzeroFlow);
    }
}

/** Select and quote a contiguous replayed prefix against the same submission snapshot. */
export function selectValidityBatchPrefix(
    policy: BatchBudgetPolicy, budget: ValiditySubmissionBudget,
    start: bigint, admittedEnd: bigint, inputs: readonly ReplayedBudgetInput[],
) {
    const gasPlan = selectBatchBudgetPrefix(policy, start, admittedEnd, inputs);
    const { snapshot, workPlasmaBudget, remainingMomentumBasePlasma, methodPlasma } = budget;
    const maxBasePlasma = maximumSubmissionBasePlasma(snapshot, workPlasmaBudget, remainingMomentumBasePlasma);
    const methodFloor = validityMethodFloor(methodPlasma);

    let accepted = 0;
    let assets = new Map<string, boolean>();
    let submission: SubmissionEstimate | null = null;
    let blockedSubmission: (SubmissionEstimate & { resources: ReturnType<typeof minimumSubmissionResources> }) | undefined;
    let stopReason: typeof gasPlan.stopReason | "asset-footprint-limit" | "submission-plasma-limit" = gasPlan.stopReason;
    for (const input of inputs.slice(0, gasPlan.accepted)) {
        const nextAssets = new Map(assets);
        mergeReplayedAssets(nextAssets, input.assetUses);
        if (nextAssets.size > maxAssetFootprint) {
            stopReason = "asset-footprint-limit";
            break;
        }
        const assetFlowCount = [...nextAssets.values()].filter(Boolean).length;
        const size = sizeSubmitValidityBatch(assetFlowCount);
        const basePlasma = size.dataPlasma > methodFloor ? size.dataPlasma : methodFloor;
        const estimate = { ...size, assetFlowCount, assetFootprint: nextAssets.size, basePlasma };
        if (basePlasma > maxBasePlasma) {
            stopReason = "submission-plasma-limit";
            if (accepted === 0) {
                blockedSubmission = {
                    ...estimate, resources: minimumSubmissionResources(basePlasma, snapshot, workPlasmaBudget, remainingMomentumBasePlasma),
                };
            }
            break;
        }
        accepted++;
        assets = nextAssets;
        submission = estimate;
    }

    const batch = accepted === gasPlan.accepted ? gasPlan
        : selectBatchBudgetPrefix(policy, start, start + BigInt(accepted), inputs.slice(0, accepted));
    return {
        ...batch, stopReason, maxBasePlasma, methodPlasma,
        ...(blockedSubmission === undefined ? {} : { blockedSubmission }),
        submission: submission === null ? null : {
            ...submission,
            assetFlowIds: [...assets].filter(([, hasFlow]) => hasFlow).map(([assetId]) => assetId).sort(),
            resourceQuote: quoteSubmissionResources(submission.basePlasma, snapshot),
        },
    };
}
