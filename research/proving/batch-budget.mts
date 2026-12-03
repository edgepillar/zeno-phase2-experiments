const maxU64 = (1n << 64n) - 1n;
const nativeMaxInputGas = 100_000_000n;
export const maxBatchInputs = 64;

// The order matches the admission input-kind byte.
export const inputKinds = [
    "CallL2", "Deposit", "DeployStart", "DeployChunk", "DeployFinalize", "Upgrade", "TransferOwnership", "BuyStorage",
] as const;
export type InputKind = (typeof inputKinds)[number];

export interface BatchBudgetPolicy {
    readonly maxBatchGas: bigint;
    readonly maxAuthorizedInputGas: bigint;
    readonly batchOverheadGas: bigint;
    readonly structuralGas: Readonly<Record<InputKind, bigint>>;
    readonly maxCompilerInputs?: number;
}

export interface BudgetInput {
    readonly ordinal: bigint;
    readonly kind: InputKind;
    readonly authorizedGas: bigint;
}

type StopReason = "admitted-tip" | "input-count-limit" | "batch-gas-limit" | "input-over-budget" | "compiler-input-limit";

function requireU64(value: bigint, field: string): void {
    if (typeof value !== "bigint" || value < 0n || value > maxU64) throw new RangeError(`Invalid ${field}`);
}

function hasExecutionBudget(kind: InputKind): boolean {
    return kind === "CallL2" || kind === "Deposit";
}

function singleInputGas(policy: BatchBudgetPolicy, kind: InputKind, inputLimit: bigint): bigint {
    return policy.batchOverheadGas + policy.structuralGas[kind] + (hasExecutionBudget(kind) ? inputLimit : 0n);
}

function gasCeilings(policy: BatchBudgetPolicy, requiredMaxAuthorizedInputGas: bigint) {
    const requiredMaxBatchGas = inputKinds.reduce((maximum, kind) => {
        const required = singleInputGas(policy, kind, requiredMaxAuthorizedInputGas);
        return required > maximum ? required : maximum;
    }, 1n);
    return {
        requiredMaxAuthorizedInputGas, requiredMaxBatchGas,
        representable: requiredMaxAuthorizedInputGas <= nativeMaxInputGas && requiredMaxBatchGas <= maxU64,
    };
}

function headGasRequirements(policy: BatchBudgetPolicy, head: BudgetInput) {
    return {
        ordinal: head.ordinal, kind: head.kind, ...gasCeilings(policy, head.authorizedGas),
        maxAuthorizedInputGas: policy.maxAuthorizedInputGas, maxBatchGas: policy.maxBatchGas,
    };
}

export function validateBatchBudgetPolicy(policy: BatchBudgetPolicy): void {
    requireU64(policy.maxBatchGas, "maximum batch gas");
    requireU64(policy.maxAuthorizedInputGas, "maximum authorized input gas");
    requireU64(policy.batchOverheadGas, "batch overhead gas");
    if (policy.maxBatchGas === 0n || policy.maxAuthorizedInputGas > nativeMaxInputGas) {
        throw new RangeError("Budget policy is outside the native input envelope");
    }
    const compilerLimit = policy.maxCompilerInputs;
    if (compilerLimit !== undefined && (!Number.isInteger(compilerLimit) || compilerLimit < 1 || compilerLimit > maxBatchInputs)) {
        throw new RangeError("Invalid compiler input limit");
    }

    for (const kind of inputKinds) {
        requireU64(policy.structuralGas[kind], `${kind} structural gas`);
        if (singleInputGas(policy, kind, policy.maxAuthorizedInputGas) > policy.maxBatchGas) {
            throw new RangeError(`${kind} cannot fit alone at its configured maximum`);
        }
    }
}

function validateBudgetInputs(start: bigint, inputs: readonly BudgetInput[]): void {
    for (const [offset, input] of inputs.entries()) {
        if (input.ordinal !== start + BigInt(offset) || !inputKinds.includes(input.kind)) {
            throw new Error("Input ordinal or kind does not match the budget window");
        }
        requireU64(input.authorizedGas, "authorized input gas");
        if (!hasExecutionBudget(input.kind) && input.authorizedGas !== 0n) {
            throw new Error("Structural input carries an execution allowance");
        }
    }
}

/** Check single-input gas fit over every authenticated page at one checkpoint. */
export function auditPendingBatchGas(
    policy: BatchBudgetPolicy, start: bigint, admittedEnd: bigint, pages: Iterable<readonly BudgetInput[]>,
) {
    const selected = { ...policy, structuralGas: { ...policy.structuralGas } };
    validateBatchBudgetPolicy(selected);
    requireU64(start, "start ordinal");
    requireU64(admittedEnd, "admitted endpoint");
    if (admittedEnd < start) throw new Error("Invalid pending range endpoints");

    let cursor = start;
    let maximumPendingGas = 0n;
    let firstBlocked: ReturnType<typeof headGasRequirements> | undefined;
    let limitingInput: ReturnType<typeof headGasRequirements> | undefined;
    for (const page of pages) {
        const pageEnd = cursor + BigInt(page.length);
        if (page.length === 0 || page.length > maxBatchInputs || pageEnd > admittedEnd) {
            throw new Error("Unexpected pending page size");
        }
        validateBudgetInputs(cursor, page);
        for (const input of page) {
            if (input.authorizedGas <= maximumPendingGas) continue;
            maximumPendingGas = input.authorizedGas;
            if (maximumPendingGas > selected.maxAuthorizedInputGas) {
                limitingInput = headGasRequirements(selected, input);
                firstBlocked ??= limitingInput;
            }
        }
        cursor = pageEnd;
    }
    if (cursor !== admittedEnd) throw new Error("Incomplete pending range");
    return {
        start, end: admittedEnd, checked: cursor - start, fits: firstBlocked === undefined,
        minimumGasCeilings: gasCeilings(selected, maximumPendingGas),
        ...(firstBlocked === undefined ? {} : { firstBlocked, limitingInput }),
    };
}

/** Guard activation using the complete authenticated queue at the activation state. */
export function assertPendingBatchGasTransition(
    next: BatchBudgetPolicy, start: bigint, admittedEnd: bigint, pages: Iterable<readonly BudgetInput[]>,
): BatchBudgetPolicy {
    const candidate = { ...next, structuralGas: { ...next.structuralGas } };
    const audit = auditPendingBatchGas(candidate, start, admittedEnd, pages);
    if (audit.firstBlocked) {
        throw new Error(`Candidate policy cannot batch pending input ${audit.firstBlocked.ordinal}`);
    }
    return candidate;
}

/** Select a contiguous prefix of the bounded authenticated input window. */
export function selectBatchBudgetPrefix(
    policy: BatchBudgetPolicy, start: bigint, admittedEnd: bigint, inputs: readonly BudgetInput[],
) {
    validateBatchBudgetPolicy(policy);
    requireU64(start, "start ordinal");
    requireU64(admittedEnd, "admitted endpoint");
    const pending = admittedEnd - start;
    const window = pending > BigInt(maxBatchInputs) ? BigInt(maxBatchInputs) : pending;
    if (pending < 0n || BigInt(inputs.length) !== window) throw new Error("Inputs do not cover the required bounded window");
    validateBudgetInputs(start, inputs);

    let accepted = 0;
    let authorizedGas = 0n;
    let structuralGas = 0n;
    let batchOverheadGas = 0n;
    let totalBatchGas = 0n;
    let compilerInputs = 0;
    const compilerLimit = policy.maxCompilerInputs ?? maxBatchInputs;
    let stopReason: StopReason = pending > window ? "input-count-limit" : "admitted-tip";
    for (const input of inputs) {
        if (input.authorizedGas > policy.maxAuthorizedInputGas) {
            stopReason = "input-over-budget";
            break;
        }
        const overhead = accepted === 0 ? policy.batchOverheadGas : 0n;
        const structural = policy.structuralGas[input.kind];
        const charge = overhead + structural + input.authorizedGas;
        if (charge > policy.maxBatchGas - totalBatchGas) {
            stopReason = "batch-gas-limit";
            break;
        }
        // Finalize and upgrade can each run the deployment compiler once.
        const compilerCharge = input.kind === "DeployFinalize" || input.kind === "Upgrade" ? 1 : 0;
        if (compilerInputs + compilerCharge > compilerLimit) {
            stopReason = "compiler-input-limit";
            break;
        }
        accepted++;
        compilerInputs += compilerCharge;
        batchOverheadGas += overhead;
        authorizedGas += input.authorizedGas;
        structuralGas += structural;
        totalBatchGas += charge;
    }
    const blockedGas = accepted === 0 && stopReason === "input-over-budget"
        ? headGasRequirements(policy, inputs[0]) : undefined;
    return {
        start, end: start + BigInt(accepted), accepted, authorizedGas, structuralGas,
        batchOverheadGas, totalBatchGas, stopReason,
        ...(blockedGas === undefined ? {} : { blockedGas }),
    };
}

/** Check the exact charge for a nonempty claimed prefix under its selected policy. */
export function checkClaimedBatchGas(
    policy: BatchBudgetPolicy, start: bigint, end: bigint, inputs: readonly BudgetInput[], claimedGas: bigint,
): void {
    requireU64(claimedGas, "claimed batch gas");
    const checked = selectBatchBudgetPrefix(policy, start, end, inputs);
    if (checked.accepted === 0 || checked.end !== end || checked.totalBatchGas !== claimedGas) {
        throw new Error("Claimed totalBatchGas differs from the budgeted prefix");
    }
}
