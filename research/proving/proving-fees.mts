const maximumPendingFees = (1n << 256n) - 1n;
const maximumHeight = (1n << 64n) - 1n;
const percent = 100n;
const burnShare = 30n;
const creditShare = percent - burnShare;

function requireAmount(value: bigint, field: string): void {
    if (typeof value !== "bigint" || value < 0n || value > maximumPendingFees) {
        throw new RangeError(`Invalid ${field}`);
    }
}

/** Reproduce Phase 1 fee settlement for one epoch and Pillar. */
export function splitSettlementFeeBucket(amount: bigint, activeAtSettlement: boolean) {
    requireAmount(amount, "pending fee amount");
    if (typeof activeAtSettlement !== "boolean") throw new RangeError("Expected a settlement eligibility assumption");
    const burned = activeAtSettlement ? amount * burnShare / percent : amount;
    return { burned, credited: amount - burned };
}

/** Compare a batch's marginal credit in an eligible fee bucket with its uncovered cost. */
export function evaluateProvingFeeCoverage(pendingFees: bigint, grossFee: bigint, uncoveredCost: bigint) {
    requireAmount(grossFee, "gross batch fee");
    requireAmount(uncoveredCost, "uncovered cost");
    const before = splitSettlementFeeBucket(pendingFees, true);
    const after = splitSettlementFeeBucket(pendingFees + grossFee, true);
    const additionalCredit = after.credited - before.credited;
    return {
        grossFee,
        additionalBurn: after.burned - before.burned,
        additionalCredit,
        uncoveredCost,
        covered: additionalCredit >= uncoveredCost,
        shortfall: additionalCredit < uncoveredCost ? uncoveredCost - additionalCredit : 0n,
    };
}

interface ProvingFeeQuoteInput {
    readonly pendingFees: bigint;
    /** Cost still uncovered by other revenue, in ZNN base units. */
    readonly uncoveredCost: bigint;
    readonly serviceUnits: bigint;
    readonly activeAtSettlement: boolean;
}

interface CheckpointFeeContext {
    readonly checkpoint: { readonly chainIdentifier: number; readonly height: number; readonly hash: { toString(): string } };
    readonly epoch: bigint;
    readonly pillarName: string;
    readonly pendingFees: bigint;
    readonly finalityHeight: bigint | null;
    readonly counters: {
        readonly totalFeesCollected: bigint;
        readonly totalFeesBurned: bigint;
        readonly totalFeesCredited: bigint;
        readonly totalRewardsCollected: bigint;
    };
}

/** Quote the lowest whole-base-unit fee per service unit under the Phase 1 reward rule. */
export function quoteProvingFee(input: ProvingFeeQuoteInput) {
    const { pendingFees, uncoveredCost, serviceUnits, activeAtSettlement } = input;
    requireAmount(uncoveredCost, "uncovered cost");
    if (typeof serviceUnits !== "bigint" || serviceUnits <= 0n) throw new RangeError("Expected positive service units");
    const baseline = splitSettlementFeeBucket(pendingFees, activeAtSettlement).credited;
    if (uncoveredCost === 0n) {
        return { status: "quoted", minimumAdditionalGross: 0n, feePerUnit: 0n, grossFee: 0n, additionalCredit: 0n } as const;
    }
    if (!activeAtSettlement) return { status: "no-eligible-credit" } as const;

    // Credit is ceil(pending * 70 / 100). Invert that ceiling at the required total credit.
    const targetCredit = baseline + uncoveredCost;
    const minimumTotal = (targetCredit - 1n) * percent / creditShare + 1n;
    const minimumAdditionalGross = minimumTotal - pendingFees;
    const feePerUnit = (minimumAdditionalGross + serviceUnits - 1n) / serviceUnits;
    const grossFee = feePerUnit * serviceUnits;
    const total = pendingFees + grossFee;
    if (total > maximumPendingFees) return { status: "pending-limit" } as const;

    const additionalCredit = splitSettlementFeeBucket(total, activeAtSettlement).credited - baseline;
    return { status: "quoted", minimumAdditionalGross, feePerUnit, grossFee, additionalCredit } as const;
}

export function feeEpochMaturityHeight(epoch: bigint, finalityHeight: bigint | null, feeEpochMomentums: bigint) {
    if (typeof epoch !== "bigint" || epoch < 0n || typeof feeEpochMomentums !== "bigint" || feeEpochMomentums < 1n ||
            (epoch + 1n) * feeEpochMomentums > maximumHeight ||
            (finalityHeight !== null && (typeof finalityHeight !== "bigint" || finalityHeight < 0n || finalityHeight > maximumHeight))) {
        throw new RangeError("Invalid Settlement fee epoch heights");
    }
    const epochEnd = (epoch + 1n) * feeEpochMomentums;
    return finalityHeight === null ? null : finalityHeight > epochEnd ? finalityHeight : epochEnd;
}

interface S3FeeEpochLoad {
    readonly epoch: bigint;
    readonly finalityHeight: bigint;
    readonly senderBuckets: bigint;
}

/** Estimate when queued fee epochs can close with an Update at every eligible height. */
export function estimateS3FeeEpochTimings(
    loads: readonly S3FeeEpochLoad[],
    { feeEpochMomentums, updateMinMomentums, maxSenderBuckets, fromHeight, lastUpdateHeight }: {
        readonly feeEpochMomentums: bigint;
        readonly updateMinMomentums: bigint;
        readonly maxSenderBuckets: number;
        readonly fromHeight: bigint;
        readonly lastUpdateHeight: bigint;
    },
) {
    if (typeof feeEpochMomentums !== "bigint" || feeEpochMomentums < 1n || feeEpochMomentums > maximumHeight ||
        typeof updateMinMomentums !== "bigint" || updateMinMomentums < 1n || updateMinMomentums > maximumHeight ||
        !Number.isSafeInteger(maxSenderBuckets) || maxSenderBuckets < 1 ||
        typeof fromHeight !== "bigint" || fromHeight < 1n || fromHeight > maximumHeight ||
        typeof lastUpdateHeight !== "bigint" || lastUpdateHeight < 0n || lastUpdateHeight > fromHeight) {
        throw new RangeError("Invalid S3 fee queue timing parameters");
    }
    const limit = BigInt(maxSenderBuckets);
    const updatesPerEpochWithoutBacklog = feeEpochMomentums / updateMinMomentums;
    let nextUpdate = lastUpdateHeight + updateMinMomentums;
    if (fromHeight > nextUpdate) nextUpdate = fromHeight;
    let previousEpoch: bigint | undefined;
    const epochs = [...loads].sort((left, right) => left.epoch < right.epoch ? -1 : Number(left.epoch > right.epoch)).map((load) => {
        const { epoch, finalityHeight, senderBuckets } = load;
        if (epoch === previousEpoch || typeof senderBuckets !== "bigint" || senderBuckets < 0n) {
            throw new RangeError("Invalid queued S3 fee epoch or sender count");
        }
        const maturityHeight = feeEpochMaturityHeight(epoch, finalityHeight, feeEpochMomentums);
        if (maturityHeight === null) throw new RangeError("A queued fee epoch requires a finality height");
        const updates = senderBuckets === 0n ? 1n : (senderBuckets + limit - 1n) / limit;
        const firstUpdateHeight = maturityHeight > nextUpdate ? maturityHeight : nextUpdate;
        const completionHeight = firstUpdateHeight + (updates - 1n) * updateMinMomentums;
        if (completionHeight > maximumHeight) throw new RangeError("S3 fee queue completion exceeds the height range");
        previousEpoch = epoch;
        nextUpdate = completionHeight + updateMinMomentums;
        return { epoch, maturityHeight, updates, firstUpdateHeight, completionHeight,
            delayAfterMaturity: completionHeight - maturityHeight };
    });
    return {
        updatesPerEpochWithoutBacklog, senderBucketsPerEpochWithoutBacklog: updatesPerEpochWithoutBacklog * limit, epochs,
    };
}

/** Quote marginal prover fees with the observed bucket and report the selected epoch's height and funding checks. */
export function quoteProvingFeeAtCheckpoint(
    context: CheckpointFeeContext, input: Omit<ProvingFeeQuoteInput, "pendingFees"> & { readonly feeEpochMomentums: bigint },
) {
    const { checkpoint, epoch, pillarName, pendingFees, finalityHeight, counters } = context;
    const { chainIdentifier, height } = checkpoint;
    const hash = checkpoint.hash.toString();
    if (!Number.isSafeInteger(chainIdentifier) || chainIdentifier < 1 || !Number.isSafeInteger(height) || height < 1 ||
            !/^[0-9a-f]{64}$/.test(hash)) throw new RangeError("Invalid proving fee checkpoint");
    const { feeEpochMomentums, ...quote } = input;
    const firstMaturityHeight = feeEpochMaturityHeight(epoch, finalityHeight, feeEpochMomentums);
    requireAmount(pendingFees, "pending fee amount");
    const { totalFeesCollected, totalFeesBurned, totalFeesCredited, totalRewardsCollected } = counters;
    for (const value of [totalFeesCollected, totalFeesBurned, totalFeesCredited, totalRewardsCollected]) {
        requireAmount(value, "fee counter");
    }
    const result = {
        checkpoint: { chainIdentifier, height, hash }, epoch, pillarName, pendingFees, firstMaturityHeight,
        matureAtCheckpoint: firstMaturityHeight !== null && BigInt(height) >= firstMaturityHeight,
    };
    const unsettledCollected = totalFeesCollected - totalFeesBurned - totalFeesCredited;
    if (unsettledCollected < 0n || totalRewardsCollected > totalFeesCredited) {
        return { ...result, status: "counter-guard", unsettledCollected: null, bucketCovered: false, fee: null } as const;
    }
    return { ...result, status: "checked", unsettledCollected, bucketCovered: pendingFees <= unsettledCollected,
        fee: quoteProvingFee({ ...quote, pendingFees }) } as const;
}
