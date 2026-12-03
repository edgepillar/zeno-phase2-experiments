import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";

const maxU64 = (1n << 64n) - 1n;
const maxDataBytes = 16_384;
const accountBlockBasePlasma = 21_000n;
const plasmaPerDataByte = 68n;
const embeddedSimpleMethodPlasma = 5n * accountBlockBasePlasma / 2n;
const embeddedWithdrawMethodPlasma = 7n * accountBlockBasePlasma / 2n;
const difficultyPerWorkPlasma = 1_500n;
const priceScale = 1_000n;
const plasmaPerFusionUnit = 2_100n;
const qsrBaseUnitsPerFusionUnit = 100_000_000n;
const minimumFuseUnits = 10n;
const legacyFusionCap = 10_500_000n;
const legacyWorkCap = 94_500n;
const dynamicPlasmaCap = 210_000_000_000n;
const validityClaimFixedBytes = 540;
const validityAssetFlowBytes = 96;
const maxValidityAssetFlows = 16;
const sp1V61WrappedProofBytes = 964;
const validitySelector = createHash("sha3-256").update("SubmitValidityBatch(bytes,bytes)").digest().subarray(0, 4);

export interface SubmissionSnapshot {
    readonly sporkEnforced: boolean;
    readonly frontier: {
        readonly version: number;
        readonly nextFusionPrice?: bigint;
        readonly nextWorkPrice?: bigint;
    };
    readonly availablePlasma: bigint;
}

export interface DynamicPlasmaConfiguration {
    readonly maxBasePlasmaInMomentum: bigint;
    readonly fusedPlasmaTarget: bigint;
    readonly powPlasmaTarget: bigint;
    readonly maxPriceChangePercent: number;
    readonly priceChangeDenominator: number;
}

export interface MomentumBasePlasmaUsage {
    readonly fusion: bigint;
    readonly work: bigint;
}

function abiWordAligned(bytes: number): number {
    return 32 * Math.ceil(bytes / 32);
}

function sendDataPlasma(dataBytes: number): bigint {
    if (dataBytes > maxDataBytes) throw new RangeError("ABI data exceeds the account-block limit");
    return accountBlockBasePlasma + plasmaPerDataByte * BigInt(dataBytes);
}

/** Size the Phase 1 SubmitBatch(bytes) ABI and apply its Settlement send floor. */
export function sizeSubmitBatch(commitmentBytes: number) {
    if (!Number.isSafeInteger(commitmentBytes) || commitmentBytes < 0) {
        throw new RangeError("Invalid commitment byte length");
    }
    const dataBytes = 68 + abiWordAligned(commitmentBytes);
    const dataPlasma = sendDataPlasma(dataBytes);
    const basePlasma = dataPlasma > embeddedSimpleMethodPlasma ? dataPlasma : embeddedSimpleMethodPlasma;
    return { dataBytes, basePlasma };
}

/** Size the candidate two-argument call for the pinned SP1 v6.1.0 profile. */
export function sizeSubmitValidityBatch(assetFlowCount: number) {
    if (!Number.isSafeInteger(assetFlowCount) || assetFlowCount < 0 || assetFlowCount > maxValidityAssetFlows) {
        throw new RangeError("Invalid validity asset flow count");
    }
    const claimBytes = validityClaimFixedBytes + assetFlowCount * validityAssetFlowBytes;
    const proofBytes = sp1V61WrappedProofBytes;
    const dataBytes = 4 + 2 * 32 + (32 + abiWordAligned(claimBytes)) + (32 + abiWordAligned(proofBytes));
    return { claimBytes, proofBytes, dataBytes, dataPlasma: sendDataPlasma(dataBytes) };
}

const validityCallMinBytes = sizeSubmitValidityBatch(0).dataBytes;
const validityCallMaxBytes = sizeSubmitValidityBatch(maxValidityAssetFlows).dataBytes;

export function hasValiditySubmissionSelector(call: Uint8Array): boolean {
    return validitySelector.every((byte, index) => call[index] === byte);
}

/** Open the two byte strings from the canonical SP1 v6.1.0 Settlement call. */
export function decodeValiditySubmissionCall(call: Uint8Array) {
    if (call.byteLength < validityCallMinBytes || call.byteLength > validityCallMaxBytes) {
        throw new Error("Invalid validity call size");
    }
    const data = Buffer.from(call);
    const readWord = (offset: number) => BigInt("0x" + data.toString("hex", offset, offset + 32));
    const claimStart = 100;
    if (!hasValiditySubmissionSelector(data) || readWord(4) !== 64n) {
        throw new Error("Invalid validity call header");
    }
    const flowCount = data.readUInt32BE(claimStart + validityClaimFixedBytes - 4);
    if (flowCount > maxValidityAssetFlows) throw new Error("Invalid validity call asset flow count");
    const { claimBytes, proofBytes, dataBytes } = sizeSubmitValidityBatch(flowCount);
    const claimEnd = claimStart + claimBytes;
    const proofLengthOffset = claimStart + abiWordAligned(claimBytes);
    const proofStart = proofLengthOffset + 32;
    const proofEnd = proofStart + proofBytes;
    if (data.length !== dataBytes || readWord(68) !== BigInt(claimBytes) ||
        readWord(36) !== BigInt(proofLengthOffset - 4) || readWord(proofLengthOffset) !== BigInt(proofBytes) ||
        data.subarray(claimEnd, proofLengthOffset).some((byte) => byte !== 0) ||
        data.subarray(proofEnd).some((byte) => byte !== 0)) {
        throw new Error("Invalid validity call layout");
    }
    return { data, claim: data.subarray(claimStart, claimEnd), wrappedProof: data.subarray(proofStart, proofEnd) };
}

function requireU64(value: bigint | undefined, field: string): asserts value is bigint {
    if (typeof value !== "bigint" || value < 0n || value > maxU64) throw new RangeError(`Invalid ${field}`);
}

function resourcePrice(value: bigint | undefined, field: string): bigint {
    requireU64(value, field);
    if (value < priceScale) throw new RangeError(`${field} is below the minimum resource price`);
    return value;
}

function priceScaledPlasma(plasma: bigint, price: bigint): bigint {
    return (plasma * price + priceScale - 1n) / priceScale;
}

export function submissionPrices(snapshot: SubmissionSnapshot) {
    const { availablePlasma, frontier, sporkEnforced } = snapshot;
    requireU64(availablePlasma, "available plasma");
    if (typeof sporkEnforced !== "boolean" || !Number.isSafeInteger(frontier.version) || frontier.version < 1) {
        throw new RangeError("Invalid frontier version or spork status");
    }

    const dynamic = sporkEnforced && frontier.version >= 2;
    const maxFusionPlasma = dynamic ? dynamicPlasmaCap : legacyFusionCap;
    if (availablePlasma > maxFusionPlasma) throw new RangeError("Available plasma exceeds the profile cap");

    const fusionPrice = dynamic ? resourcePrice(frontier.nextFusionPrice, "fusion price") : priceScale;
    const workPrice = dynamic ? resourcePrice(frontier.nextWorkPrice, "work price") : priceScale;
    const maxWorkPlasma = dynamic ? dynamicPlasmaCap : legacyWorkCap;
    return { availablePlasma, dynamic, fusionPrice, workPrice, maxFusionPlasma, maxWorkPlasma };
}

type MomentumPricingContext = Pick<SubmissionSnapshot, "frontier" | "sporkEnforced">;

function dynamicMomentumPrices(context: MomentumPricingContext) {
    const { fusionPrice, workPrice } = submissionPrices({ ...context, availablePlasma: 0n });
    if (!context.sporkEnforced) throw new RangeError("Momentum price projections require Dynamic Plasma enforcement");
    // The first Dynamic Plasma child uses the minimum prices from an unpriced v1 parent.
    return { fusionPrice, workPrice };
}

/** Split a quoted user block's nominal base under the momentum's prices. */
export function splitDynamicMomentumBasePlasma(
    basePlasma: bigint, fusedPlasma: bigint, workPlasma: bigint, context: MomentumPricingContext,
): MomentumBasePlasmaUsage {
    const { fusionPrice, workPrice } = dynamicMomentumPrices(context);
    requireU64(basePlasma, "base plasma");
    requireU64(fusedPlasma, "paid fusion plasma");
    requireU64(workPlasma, "paid work plasma");
    if (workPlasma === 0n) return { fusion: basePlasma, work: 0n };
    if (fusedPlasma === 0n) return { fusion: 0n, work: basePlasma };

    const weightedFusion = fusedPlasma * workPrice;
    const weightedWork = workPlasma * fusionPrice;
    const fusion = basePlasma * weightedFusion / (weightedFusion + weightedWork);
    return { fusion, work: basePlasma - fusion };
}

/** Project the two header prices for one fully specified Dynamic Plasma momentum. */
export function projectDynamicPlasmaPrices(
    context: MomentumPricingContext, config: DynamicPlasmaConfiguration, usage: MomentumBasePlasmaUsage,
) {
    const { fusionPrice, workPrice } = dynamicMomentumPrices(context);
    const { maxBasePlasmaInMomentum, fusedPlasmaTarget, powPlasmaTarget, maxPriceChangePercent, priceChangeDenominator } = config;
    requireU64(maxBasePlasmaInMomentum, "momentum cap");
    requireU64(fusedPlasmaTarget, "fusion plasma target");
    requireU64(powPlasmaTarget, "work plasma target");
    requireU64(usage.fusion, "momentum fusion usage");
    requireU64(usage.work, "momentum work usage");
    if (maxBasePlasmaInMomentum < 210_000n || maxBasePlasmaInMomentum > 210_000_000_000_000n ||
        fusedPlasmaTarget === 0n || powPlasmaTarget === 0n || fusedPlasmaTarget + powPlasmaTarget > maxBasePlasmaInMomentum) {
        throw new RangeError("Invalid Dynamic Plasma momentum targets or cap");
    }
    if (usage.fusion + usage.work > maxBasePlasmaInMomentum) throw new RangeError("Usage exceeds the momentum cap");
    if (![maxPriceChangePercent, priceChangeDenominator].every((value) => Number.isInteger(value) && value >= 1 && value <= 100)) {
        throw new RangeError("Invalid Dynamic Plasma adjustment factors");
    }
    const percent = BigInt(maxPriceChangePercent);
    const denominator = BigInt(priceChangeDenominator);
    return {
        nextFusionPrice: nextResourcePrice(fusionPrice, usage.fusion, fusedPlasmaTarget, percent, denominator),
        nextWorkPrice: nextResourcePrice(workPrice, usage.work, powPlasmaTarget, percent, denominator),
    };
}

function nextResourcePrice(price: bigint, used: bigint, target: bigint, percent: bigint, denominator: bigint): bigint {
    const numerator = price * (used - target);
    const divisor = target * denominator;
    let change = numerator / divisor;
    // Go uses Euclidean division with a positive divisor, including when usage is below target.
    if (numerator < 0n && numerator % divisor !== 0n) change -= 1n;
    const lower = price * (100n - percent) / 100n;
    const upper = price * (100n + percent) / 100n;
    const adjusted = price + change;
    const bounded = adjusted < lower ? lower : adjusted > upper ? upper : adjusted;
    const next = bounded < priceScale ? priceScale : bounded;
    requireU64(next, "projected resource price");
    return next;
}

/** Size one additional Fuse for a required confirmed capacity under the selected pricing profile. */
export function quoteAdditionalFusionCollateral(confirmed: SubmissionSnapshot, requiredConfirmedFusionPlasma: bigint) {
    requireU64(requiredConfirmedFusionPlasma, "required confirmed fusion plasma");
    const { availablePlasma: confirmedFusionPlasma, maxFusionPlasma } = submissionPrices(confirmed);
    if (requiredConfirmedFusionPlasma > maxFusionPlasma) throw new RangeError("Required fusion exceeds the profile cap");
    if (confirmedFusionPlasma % plasmaPerFusionUnit !== 0n) {
        throw new RangeError("Confirmed fusion plasma must represent whole fusion units");
    }
    if (requiredConfirmedFusionPlasma <= confirmedFusionPlasma) {
        return { additionalQsrBaseUnits: 0n, projectedConfirmedFusionPlasma: confirmedFusionPlasma };
    }

    const shortfall = requiredConfirmedFusionPlasma - confirmedFusionPlasma;
    const unitsForShortfall = (shortfall + plasmaPerFusionUnit - 1n) / plasmaPerFusionUnit;
    const addedUnits = unitsForShortfall < minimumFuseUnits ? minimumFuseUnits : unitsForShortfall;
    const uncapped = confirmedFusionPlasma + addedUnits * plasmaPerFusionUnit;
    return {
        additionalQsrBaseUnits: addedUnits * qsrBaseUnitsPerFusionUnit,
        projectedConfirmedFusionPlasma: uncapped < maxFusionPlasma ? uncapped : maxFusionPlasma,
    };
}

/** Quote the payer's Plasma for a Plasma-contract Fuse(address) user send. */
export function quoteFuseSend(snapshot: SubmissionSnapshot, workPlasmaBudget: bigint, remainingMomentumBasePlasma?: bigint) {
    return quoteFixedAccountBlock(4 + 32, embeddedSimpleMethodPlasma, snapshot, workPlasmaBudget, remainingMomentumBasePlasma);
}

/** Quote a CancelFuse(hash) user send under the selected pricing profile. */
export function quoteCancelFuseSend(snapshot: SubmissionSnapshot, workPlasmaBudget: bigint, remainingMomentumBasePlasma?: bigint) {
    return quoteFixedAccountBlock(4 + 32, embeddedWithdrawMethodPlasma, snapshot, workPlasmaBudget, remainingMomentumBasePlasma);
}

/** Quote a user receive for the Plasma contract's QSR refund. */
export function quoteFusionRefundReceive(
    snapshot: SubmissionSnapshot, workPlasmaBudget: bigint, remainingMomentumBasePlasma?: bigint,
) {
    return quoteFixedAccountBlock(0, accountBlockBasePlasma, snapshot, workPlasmaBudget, remainingMomentumBasePlasma);
}

function quoteFixedAccountBlock(
    dataBytes: number, basePlasma: bigint, snapshot: SubmissionSnapshot, workPlasmaBudget: bigint,
    remainingMomentumBasePlasma?: bigint,
) {
    const maxBasePlasma = maximumSubmissionBasePlasma(snapshot, workPlasmaBudget, remainingMomentumBasePlasma);
    const estimate = { dataBytes, basePlasma, maxBasePlasma };
    if (basePlasma > maxBasePlasma) {
        return { ...estimate, status: "over-budget" as const,
            thresholds: minimumSubmissionResources(basePlasma, snapshot, workPlasmaBudget, remainingMomentumBasePlasma) };
    }

    const resourceQuote = quoteSubmissionResources(basePlasma, snapshot);
    const { availablePlasma } = snapshot;
    const fusedPlasma = availablePlasma < resourceQuote.fusionOnlyPlasma ? availablePlasma : resourceQuote.fusionOnlyPlasma;
    return { ...estimate, status: "within-budget" as const, fusedPlasma, resourceQuote };
}

/** Check the confirmed snapshot before subtracting usage selected since that snapshot. */
export function remainingSubmissionCapacity(
    confirmed: SubmissionSnapshot, momentumCap: bigint | null,
    unconfirmedFusionSpent: bigint, momentumBasePlasmaUsed: bigint,
) {
    const { availablePlasma } = submissionPrices(confirmed);
    if (momentumCap !== null) requireU64(momentumCap, "configured momentum plasma cap");
    if (typeof unconfirmedFusionSpent !== "bigint" || unconfirmedFusionSpent < 0n ||
        unconfirmedFusionSpent > availablePlasma) {
        throw new RangeError("Unconfirmed fusion spend exceeds the confirmed capacity or is invalid");
    }
    requireU64(momentumBasePlasmaUsed, "selected momentum plasma usage");
    if (momentumCap !== null && momentumBasePlasmaUsed > momentumCap) {
        throw new RangeError("Selected momentum plasma exceeds the configured capacity");
    }
    return {
        availablePlasma: availablePlasma - unconfirmedFusionSpent,
        remainingMomentumBasePlasma: momentumCap === null ? undefined : momentumCap - momentumBasePlasmaUsed,
    };
}

/** Reproduce the Go RPC request arithmetic using availability and prices from one snapshot. */
export function quoteSubmissionResources(basePlasma: bigint, snapshot: SubmissionSnapshot) {
    requireU64(basePlasma, "base plasma");
    const { availablePlasma, dynamic, fusionPrice, workPrice, maxWorkPlasma } = submissionPrices(snapshot);
    const fusionOnlyPlasma = priceScaledPlasma(basePlasma, fusionPrice);
    requireU64(fusionOnlyPlasma, "fusion-only plasma");

    const effectiveFusion = availablePlasma * priceScale / fusionPrice;
    const uncoveredPlasma = availablePlasma >= fusionOnlyPlasma ? 0n : basePlasma - effectiveFusion;
    const workPlasma = priceScaledPlasma(uncoveredPlasma, workPrice);
    requireU64(workPlasma, "work plasma");

    const profile = dynamic ? "dynamic" : "legacy";
    const resources = { profile, fusionOnlyPlasma, workPlasma, maxWorkPlasma };
    if (workPlasma > maxWorkPlasma) return { ...resources, status: "work-cap-exceeded" } as const;

    return { ...resources, status: "quoted", requiredDifficulty: workPlasma * difficultyPerWorkPlasma } as const;
}

/** Invert the RPC quote and apply an optional remaining nominal momentum budget. */
export function maximumSubmissionBasePlasma(
    snapshot: SubmissionSnapshot,
    workPlasmaBudget: bigint,
    remainingMomentumBasePlasma?: bigint,
): bigint {
    requireU64(workPlasmaBudget, "work plasma budget");
    if (remainingMomentumBasePlasma !== undefined) requireU64(remainingMomentumBasePlasma, "remaining momentum base plasma");
    const { availablePlasma, fusionPrice, workPrice, maxWorkPlasma } = submissionPrices(snapshot);
    const allowedWork = workPlasmaBudget < maxWorkPlasma ? workPlasmaBudget : maxWorkPlasma;
    const effectiveFusion = availablePlasma * priceScale / fusionPrice;
    const effectiveWork = allowedWork * priceScale / workPrice;

    // The RPC also computes and bounds the fusion-only quote for a mixed payment.
    const maxFusionQuoteBase = maxU64 * priceScale / fusionPrice;
    const momentumBudget = remainingMomentumBasePlasma ?? maxU64;
    const maxQuotedBase = maxFusionQuoteBase < momentumBudget ? maxFusionQuoteBase : momentumBudget;
    const payableBase = effectiveFusion + effectiveWork;
    return payableBase < maxQuotedBase ? payableBase : maxQuotedBase;
}

/** Find the minimum budget for either payment resource while keeping the other fixed. */
export function minimumSubmissionResources(
    basePlasma: bigint, snapshot: SubmissionSnapshot, workPlasmaBudget: bigint, remainingMomentumBasePlasma?: bigint,
) {
    requireU64(basePlasma, "base plasma");
    requireU64(workPlasmaBudget, "work plasma budget");
    if (remainingMomentumBasePlasma !== undefined) requireU64(remainingMomentumBasePlasma, "remaining momentum base plasma");
    const { availablePlasma, fusionPrice, workPrice, maxFusionPlasma, maxWorkPlasma } = submissionPrices(snapshot);
    if (remainingMomentumBasePlasma !== undefined && basePlasma > remainingMomentumBasePlasma) {
        return { status: "momentum-cap-exceeded", requiredMomentumBasePlasma: basePlasma } as const;
    }
    if (priceScaledPlasma(basePlasma, fusionPrice) > maxU64) return { status: "fusion-quote-overflow" } as const;

    const allowedWork = workPlasmaBudget < maxWorkPlasma ? workPlasmaBudget : maxWorkPlasma;
    const effectiveFusion = availablePlasma * priceScale / fusionPrice;
    const effectiveWork = allowedWork * priceScale / workPrice;
    const requiredWork = priceScaledPlasma(basePlasma > effectiveFusion ? basePlasma - effectiveFusion : 0n, workPrice);
    const requiredFusion = priceScaledPlasma(basePlasma > effectiveWork ? basePlasma - effectiveWork : 0n, fusionPrice);
    return {
        status: "thresholds",
        minimumWorkPlasma: requiredWork <= maxWorkPlasma ? requiredWork : null,
        minimumAvailableFusionPlasma: requiredFusion <= maxFusionPlasma ? requiredFusion : null,
    } as const;
}
