const maxU64 = (1n << 64n) - 1n;
const maxDomainId = 0xffff_ffff;

export interface ProposerMember {
    readonly key: string;
    readonly active: boolean;
    readonly timedOut: boolean;
}

/** The pre-acceptance state at one authenticated L1 height. */
export interface RoundRobinView {
    readonly domainId: number;
    readonly height: bigint;
    readonly epochLength: bigint;
    readonly timeout: bigint;
    /** S3 head age threshold. Omit for the S2-only policy. */
    readonly permissionlessTimeout?: bigint;
    readonly eligibilityChangedAt: bigint;
    readonly admittedCount: bigint;
    readonly consumedCount: bigint;
    readonly members: readonly ProposerMember[];
    /** Canonical confirmation height of the successful receive at each ordinal. */
    readonly receiveHeights: ReadonlyMap<bigint, bigint>;
}

export interface PrefixSubmission {
    /** The sender's resolved executor key, or null for a confirmed absence. */
    readonly submitter: string | null;
    readonly start: bigint;
    readonly end: bigint;
}

function isMemberKey(key: unknown): key is string {
    return typeof key === "string" && key.length === 64 && /^[0-9a-f]{64}$/.test(key);
}

function headHeight(view: RoundRobinView, cursor: bigint): bigint | null {
    if (cursor === view.admittedCount) return null;
    const height = view.receiveHeights.get(cursor);
    if (typeof height !== "bigint" || height <= 0n || height > view.height) {
        throw new Error("Missing or invalid confirmation height for the backlog head");
    }
    return height;
}

export function validateProposerTimeouts(timeout: bigint, permissionlessTimeout?: bigint): void {
    if (typeof timeout !== "bigint" || timeout < 0n || timeout > maxU64) {
        throw new Error("Invalid u64 field in proposer view");
    }
    if (timeout === 0n) throw new Error("Expected a positive proposer timeout");
    if (permissionlessTimeout !== undefined && (typeof permissionlessTimeout !== "bigint" ||
        permissionlessTimeout <= timeout || permissionlessTimeout > maxU64)) {
        throw new Error("Invalid permissionless timeout");
    }
}

export function validateProposerTiming(epochLength: bigint, timeout: bigint, permissionlessTimeout?: bigint): void {
    if (typeof epochLength !== "bigint" || epochLength < 0n || epochLength > maxU64) {
        throw new Error("Invalid u64 field in proposer view");
    }
    if (epochLength === 0n) throw new Error("Inconsistent proposer view");
    validateProposerTimeouts(timeout, permissionlessTimeout);
}

/** Check scheduling for a sender whose executor lookup has completed at this view. */
export function evaluateRoundRobinProposer(view: RoundRobinView, submitter: PrefixSubmission["submitter"]) {
    if (!Number.isInteger(view.domainId) || view.domainId < 0 || view.domainId > maxDomainId) {
        throw new Error("Invalid domain ID");
    }
    for (const value of [view.height, view.eligibilityChangedAt, view.admittedCount, view.consumedCount]) {
        if (typeof value !== "bigint" || value < 0n || value > maxU64) throw new Error("Invalid u64 field in proposer view");
    }
    if (view.eligibilityChangedAt > view.height || view.consumedCount > view.admittedCount) {
        throw new Error("Inconsistent proposer view");
    }
    const { permissionlessTimeout } = view;
    validateProposerTiming(view.epochLength, view.timeout, permissionlessTimeout);

    const keys = new Set<string>();
    const eligible: string[] = [];
    let activeCount = 0;
    let submitterActive = false;
    for (const member of view.members) {
        if (!isMemberKey(member.key) || keys.has(member.key)) {
            throw new Error("Invalid or duplicate proposer member key");
        }
        keys.add(member.key);
        if (!member.active) continue;
        activeCount++;
        if (!member.timedOut) eligible.push(member.key);
        if (member.key === submitter) submitterActive = true;
    }
    // Fixed-width lowercase hex sorts in the same order as the storage bytes.
    eligible.sort();
    const epoch = view.height / view.epochLength;
    const primary = eligible.length === 0 ? null
        : eligible[Number((epoch + BigInt(view.domainId)) % BigInt(eligible.length))];
    const backlogSinceHeight = headHeight(view, view.consumedCount);
    const age = backlogSinceHeight === null ? null : view.height - backlogSinceHeight;
    const fallbackOpen = age !== null && activeCount > 0 && (primary === null || age >= view.timeout);
    const memberMaySubmit = age !== null && submitterActive && (primary === submitter || fallbackOpen);
    const permissionlessOpen = age !== null && permissionlessTimeout !== undefined && age >= permissionlessTimeout;
    const viaPermissionlessFallback = permissionlessOpen && !memberMaySubmit && (submitter === null || isMemberKey(submitter));
    const maySubmit = memberMaySubmit || viaPermissionlessFallback;

    let markTimedOut: string | null = null;
    if (fallbackOpen && memberMaySubmit && primary !== null && primary !== submitter && backlogSinceHeight !== null) {
        const epochStart = epoch * view.epochLength;
        // Require one full window since all three clocks had started.
        if ([epochStart, backlogSinceHeight, view.eligibilityChangedAt].every((height) => view.height - height >= view.timeout)) {
            markTimedOut = primary;
        }
    }
    return { primary, backlogSinceHeight, fallbackOpen, permissionlessOpen, viaPermissionlessFallback, maySubmit, markTimedOut };
}

/** Apply the scheduling effects of a prefix that passed normal batch validation. */
export function acceptRoundRobinPrefix(view: RoundRobinView, submission: PrefixSubmission) {
    if (submission.start !== view.consumedCount || submission.end <= submission.start || submission.end > view.admittedCount) {
        throw new Error("Accepted prefix must advance the current cursor within the admitted range");
    }
    const decision = evaluateRoundRobinProposer(view, submission.submitter);
    if (!decision.maySubmit) throw new Error("Submitter is ineligible at this cursor");
    const backlogSinceHeight = headHeight(view, submission.end);
    if (decision.viaPermissionlessFallback) {
        return { next: { ...view, consumedCount: submission.end }, backlogSinceHeight };
    }
    let eligibilityChanged = false;
    const members = view.members.map((member) => {
        const timedOut = member.key === submission.submitter ? false
            : member.key === decision.markTimedOut || member.timedOut;
        if (timedOut === member.timedOut) return member;
        eligibilityChanged = true;
        return { ...member, timedOut };
    });
    const next: RoundRobinView = {
        ...view, consumedCount: submission.end, members,
        eligibilityChangedAt: eligibilityChanged ? view.height : view.eligibilityChangedAt,
    };
    return { next, backlogSinceHeight };
}
