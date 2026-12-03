import assert from "node:assert/strict";
import { test } from "node:test";
import { assertPendingBatchGasTransition, auditPendingBatchGas, checkClaimedBatchGas, inputKinds, maxBatchInputs,
    selectBatchBudgetPrefix, validateBatchBudgetPolicy } from "./batch-budget.mts";
import type { BatchBudgetPolicy, BudgetInput, InputKind } from "./batch-budget.mts";

const policy: BatchBudgetPolicy = {
    maxBatchGas: 20_000n, maxAuthorizedInputGas: 5_000n, batchOverheadGas: 1_000n,
    structuralGas: { CallL2: 750n, Deposit: 500n, DeployStart: 100n, DeployChunk: 200n,
        DeployFinalize: 1_500n, Upgrade: 1_800n, TransferOwnership: 100n, BuyStorage: 200n },
};

const input = (ordinal: bigint, kind: InputKind, authorizedGas = 0n): BudgetInput => ({ ordinal, kind, authorizedGas });

// Authorized caps from the five successful deposits in the retained R9 ledger.
const archivedCaps = [5_000n, 5_000n, 5_000n, 5_000n, 5_000n];

// Input order and authorized gas from the retained version 2 deployment claim.
const deploymentKinds: readonly InputKind[] = [
    "DeployStart", "DeployChunk", "DeployChunk", "DeployFinalize", "BuyStorage", "CallL2", "TransferOwnership",
    "DeployStart", "DeployChunk", "Upgrade", "CallL2", "TransferOwnership", "TransferOwnership", "BuyStorage",
    "DeployStart", "DeployChunk", "DeployFinalize",
];
const deploymentInputs = deploymentKinds.map((kind, ordinal) => input(BigInt(ordinal), kind, kind === "CallL2" ? 10_000_000n : 0n));
const deploymentPolicy = { ...policy, maxBatchGas: 50_000_000n, maxAuthorizedInputGas: 10_000_000n };

test("rejects a policy transition that would strand an admitted input", () => {
    const pending = [input(0n, "CallL2", 5_000n)];
    const reduced = { ...policy, maxAuthorizedInputGas: 4_999n };
    assert.throws(() => assertPendingBatchGasTransition(reduced, 0n, 1n, [pending]), /pending input 0/);
    const active = assertPendingBatchGasTransition(policy, 0n, 1n, [pending]);
    assert.equal(selectBatchBudgetPrefix(active, 0n, 1n, pending).accepted, 1);
    assert.throws(() => assertPendingBatchGasTransition(reduced, 0n, 1n, []), /Incomplete pending range/);
    assert.equal(assertPendingBatchGasTransition(reduced, 1n, 1n, []).maxAuthorizedInputGas, 4_999n);
});

test("drains the complete paged queue after tightening both gas ceilings", (t) => {
    const start = 17n;
    const allowances: Partial<Record<InputKind, bigint>> = { CallL2: 3_500n, Deposit: 4_500n };
    const pending = Array.from({ length: 130 }, (_, offset) => {
        const kind = inputKinds[offset % inputKinds.length];
        const gas = offset === 128 ? 5_000n : (allowances[kind] ?? 0n);
        return input(start + BigInt(offset), kind, gas);
    });
    const end = start + BigInt(pending.length);
    const pages = [pending.slice(0, 64), pending.slice(64, 128), pending.slice(128)];
    const previous = { ...policy, maxAuthorizedInputGas: 10_000n };
    const next = { ...previous, maxAuthorizedInputGas: 5_000n, maxBatchGas: 6_750n, maxCompilerInputs: 1 };
    const active = assertPendingBatchGasTransition(next, start, end, pages);
    assert.deepEqual(active, next);
    assert.equal(auditPendingBatchGas(active, start, end, pages).checked, 130n);

    let cursor = start;
    let accepted = 0;
    let totalGas = 0n;
    let batches = 0;
    while (cursor < end) {
        const offset = Number(cursor - start);
        const window = pending.slice(offset, offset + maxBatchInputs);
        const plan = selectBatchBudgetPrefix(active, cursor, end, window);
        assert.ok(plan.end > cursor && plan.end <= end);
        assert.ok(plan.totalBatchGas <= active.maxBatchGas);
        const prefix = window.slice(0, plan.accepted);
        const expected = prefix.reduce((gas, row) => gas + row.authorizedGas + next.structuralGas[row.kind],
            next.batchOverheadGas);
        checkClaimedBatchGas(active, cursor, plan.end, prefix, expected);
        cursor = plan.end;
        totalGas += plan.totalBatchGas;
        accepted += plan.accepted;
        batches++;
    }
    assert.equal(cursor, end);
    assert.equal(accepted, pending.length);
    assert.equal(totalGas, pending.reduce((gas, row) => gas + row.authorizedGas + next.structuralGas[row.kind],
        BigInt(batches) * next.batchOverheadGas));
    t.diagnostic(`Paged gas transition drained ${accepted} inputs in ${batches} batches using ${totalGas} gas`);
});

test("checks the final admitted input before tightening the policy", () => {
    const prefix = Array.from({ length: maxBatchInputs }, (_, ordinal) => input(BigInt(ordinal), "CallL2", 4_000n));
    const last = input(BigInt(maxBatchInputs), "Deposit", 5_000n);
    const end = last.ordinal + 1n;
    const tightened = { ...policy, maxAuthorizedInputGas: 4_999n, maxBatchGas: 6_749n };
    assert.equal(auditPendingBatchGas(tightened, 0n, last.ordinal, [prefix]).fits, true);
    assert.throws(() => assertPendingBatchGasTransition(tightened, 0n, end, [prefix]), /Incomplete pending range/);
    const audit = auditPendingBatchGas(tightened, 0n, end, [prefix, [last]]);
    assert.equal(audit.checked, end);
    assert.equal(audit.firstBlocked?.ordinal, last.ordinal);
    assert.throws(() => assertPendingBatchGasTransition(tightened, 0n, end, [prefix, [last]]), /pending input 64/);
    const active = assertPendingBatchGasTransition(policy, last.ordinal, end, [[last]]);
    assert.equal(selectBatchBudgetPrefix(active, last.ordinal, end, [last]).end, end);
    assert.deepEqual(assertPendingBatchGasTransition(tightened, end, end, []), tightened);
});

test("all eight admitted kinds contribute structural gas", () => {
    const inputs = inputKinds.map((kind, i) => input(BigInt(i), kind, i < 2 ? 5_000n : 0n));
    const plan = selectBatchBudgetPrefix(policy, 0n, 8n, inputs);
    assert.deepEqual(plan, { start: 0n, end: 8n, accepted: 8, authorizedGas: 10_000n,
        structuralGas: 5_150n, batchOverheadGas: 1_000n, totalBatchGas: 16_150n, stopReason: "admitted-tip" });
});

test("archived admissions split into contiguous batches and charge overhead on each batch", () => {
    const inputs = archivedCaps.map((gas, i) => input(BigInt(i), "Deposit", gas));
    const cap = { ...policy, maxBatchGas: 12_500n };
    const first = selectBatchBudgetPrefix(cap, 0n, 5n, inputs);
    assert.deepEqual(first, { start: 0n, end: 2n, accepted: 2, authorizedGas: 10_000n,
        structuralGas: 1_000n, batchOverheadGas: 1_000n, totalBatchGas: 12_000n, stopReason: "batch-gas-limit" });
    const second = selectBatchBudgetPrefix(cap, first.end, 5n, inputs.slice(first.accepted));
    assert.equal(second.end, 4n);
    assert.equal(second.totalBatchGas, first.totalBatchGas);
    const last = selectBatchBudgetPrefix(cap, second.end, 5n, inputs.slice(Number(second.end)));
    assert.equal(last.end, 5n);
    assert.equal(last.totalBatchGas, 6_500n);
    assert.equal(last.stopReason, "admitted-tip");
});

test("zero execution gas does not exempt a deployment from the batch budget", () => {
    const cap = { ...policy, maxBatchGas: 3_000n, maxAuthorizedInputGas: 1_000n };
    const inputs = [input(0n, "DeployFinalize"), input(1n, "Upgrade")];
    const plan = selectBatchBudgetPrefix(cap, 0n, 2n, inputs);
    assert.equal(plan.end, 1n);
    assert.equal(plan.authorizedGas, 0n);
    assert.equal(plan.totalBatchGas, 2_500n);
    assert.equal(plan.stopReason, "batch-gas-limit");
});

test("a compiler input limit splits the archived deployment batch at exact ordinals", () => {
    const cap = { ...deploymentPolicy, maxCompilerInputs: 1 };
    const full = selectBatchBudgetPrefix(deploymentPolicy, 0n, 17n, deploymentInputs);
    assert.equal(full.end, 17n);
    assert.equal(full.authorizedGas, 20_000_000n);
    assert.equal(full.totalBatchGas, 20_009_100n);

    const first = selectBatchBudgetPrefix(cap, 0n, 17n, deploymentInputs);
    const next = selectBatchBudgetPrefix(cap, first.end, 17n, deploymentInputs.slice(first.accepted));
    const last = selectBatchBudgetPrefix(cap, next.end, 17n, deploymentInputs.slice(Number(next.end)));
    assert.deepEqual([first, next, last].map(({ start, end, totalBatchGas, stopReason }) =>
        [start, end, totalBatchGas, stopReason]), [
        [0n, 9n, 10_004_350n, "compiler-input-limit"],
        [9n, 16n, 10_004_250n, "compiler-input-limit"],
        [16n, 17n, 2_500n, "admitted-tip"],
    ]);
});

test("claim checking applies the same compiler limit to the claimed prefix", () => {
    const cap = { ...deploymentPolicy, maxCompilerInputs: 2 };
    const fits = selectBatchBudgetPrefix(cap, 0n, 17n, deploymentInputs);
    assert.equal(fits.end, 16n);
    checkClaimedBatchGas(cap, 0n, 16n, deploymentInputs.slice(0, 16), fits.totalBatchGas);
    assert.throws(() => checkClaimedBatchGas(cap, 0n, 17n, deploymentInputs, 20_009_100n), /budgeted prefix/);
});

test("the compiler limit always permits a single supported deployment input", () => {
    for (const maxCompilerInputs of [0, -1, 1.5, maxBatchInputs + 1]) {
        assert.throws(() => validateBatchBudgetPolicy({ ...policy, maxCompilerInputs }), /compiler input limit/);
    }
    const plan = selectBatchBudgetPrefix({ ...policy, maxCompilerInputs: 1 }, 0n, 1n, [input(0n, "Upgrade")]);
    assert.equal(plan.end, 1n);
    assert.equal(plan.authorizedGas, 0n);
});

test("a lowered input limit exposes the outstanding head without skipping it", () => {
    const inputs = [input(20n, "Deposit", 5_000n), input(21n, "DeployStart")];
    const reduced = { ...policy, maxAuthorizedInputGas: 4_000n, maxBatchGas: 6_000n };
    const plan = selectBatchBudgetPrefix(reduced, 20n, 22n, inputs);
    assert.equal(plan.end, 20n);
    assert.equal(plan.totalBatchGas, 0n);
    assert.equal(plan.stopReason, "input-over-budget");
    assert.deepEqual(plan.blockedGas, {
        ordinal: 20n, kind: "Deposit", requiredMaxAuthorizedInputGas: 5_000n, requiredMaxBatchGas: 6_750n,
        maxAuthorizedInputGas: 4_000n, maxBatchGas: 6_000n, representable: true,
    });
    const fitting = { ...reduced, maxAuthorizedInputGas: 5_000n, maxBatchGas: 6_750n };
    assert.equal(selectBatchBudgetPrefix(fitting, 20n, 22n, inputs).end, 22n);
    assert.throws(() => validateBatchBudgetPolicy({ ...fitting, maxBatchGas: 6_749n }), /CallL2 cannot fit alone/);
    assert.equal(selectBatchBudgetPrefix(policy, 20n, 22n, inputs).end, 22n);
});

test("reports when a head's required ceilings exceed the policy integer bounds", () => {
    const cap = (1n << 64n) - 1n;
    const plan = selectBatchBudgetPrefix(policy, 20n, 21n, [input(20n, "CallL2", cap)]);
    assert.equal(plan.end, 20n);
    assert.equal(plan.blockedGas?.representable, false);
    assert.equal(plan.blockedGas?.requiredMaxAuthorizedInputGas, cap);
    assert.equal(plan.blockedGas?.requiredMaxBatchGas, cap + 1_750n);
});

test("audits every pending page and finds the gas ceilings required by the whole range", () => {
    const start = 20n;
    const pending = Array.from({ length: 66 }, (_, index) => input(start + BigInt(index), "Deposit", 3_000n));
    pending[63] = input(83n, "Deposit", 4_500n);
    pending[65] = input(85n, "CallL2", 5_000n);
    const pages = [pending.slice(0, 64), pending.slice(64)];
    const reduced = { ...policy, maxAuthorizedInputGas: 4_000n, maxBatchGas: 6_000n };
    const proposed = auditPendingBatchGas(reduced, start, 86n, pages);
    assert.equal(proposed.fits, false);
    assert.equal(proposed.checked, 66n);
    assert.equal(proposed.firstBlocked?.ordinal, 83n);
    assert.equal(proposed.firstBlocked?.requiredMaxBatchGas, 6_250n);
    assert.equal(proposed.limitingInput?.ordinal, 85n);
    assert.equal(proposed.limitingInput?.requiredMaxBatchGas, 6_750n);
    const minimumGasCeilings = {
        requiredMaxAuthorizedInputGas: 5_000n, requiredMaxBatchGas: 6_750n, representable: true,
    };
    assert.deepEqual(proposed.minimumGasCeilings, minimumGasCeilings);

    const exact = { ...reduced, maxAuthorizedInputGas: 5_000n, maxBatchGas: 6_750n };
    assert.deepEqual(auditPendingBatchGas(exact, start, 86n, pages), {
        start, end: 86n, checked: 66n, fits: true, minimumGasCeilings,
    });
    assert.deepEqual(auditPendingBatchGas(policy, start, 86n, pages).minimumGasCeilings, minimumGasCeilings);
    assert.throws(() => validateBatchBudgetPolicy({ ...exact, maxBatchGas: 6_749n }), /CallL2 cannot fit alone/);
});

test("requires a complete contiguous pending range before reporting gas compatibility", () => {
    const inputs = [input(20n, "Deposit", 5_000n), input(21n, "DeployStart")];
    assert.throws(() => auditPendingBatchGas(policy, 20n, 22n, [inputs.slice(0, 1)]), /incomplete pending range/i);
    assert.throws(() => auditPendingBatchGas(policy, 20n, 22n, [[inputs[1]], [inputs[0]]]), /ordinal/);
    assert.throws(() => auditPendingBatchGas(policy, 20n, 21n, [inputs]), /pending page/);
    assert.throws(() => auditPendingBatchGas(policy, 20n, 22n, [[], inputs]), /pending page/);
    const tooWide = Array.from({ length: 65 }, (_, index) => input(20n + BigInt(index), "DeployStart"));
    assert.throws(() => auditPendingBatchGas(policy, 20n, 85n, [tooWide]), /pending page/);
    assert.deepEqual(auditPendingBatchGas(policy, 20n, 20n, []), {
        start: 20n, end: 20n, checked: 0n, fits: true,
        minimumGasCeilings: { requiredMaxAuthorizedInputGas: 0n, requiredMaxBatchGas: 2_800n, representable: true },
    });
});

test("the pending gas envelope preserves the nonzero batch cap and reports unrepresentable ceilings", () => {
    const structuralGas = Object.fromEntries(inputKinds.map((kind) => [kind, 0n])) as Record<InputKind, bigint>;
    const zeroCharges = { ...policy, structuralGas, batchOverheadGas: 0n };
    assert.deepEqual(auditPendingBatchGas(zeroCharges, 0n, 0n, []).minimumGasCeilings, {
        requiredMaxAuthorizedInputGas: 0n, requiredMaxBatchGas: 1n, representable: true,
    });
    const cap = (1n << 64n) - 1n;
    const result = auditPendingBatchGas(policy, 0n, 1n, [[input(0n, "Deposit", cap)]]);
    assert.deepEqual(result.minimumGasCeilings, {
        requiredMaxAuthorizedInputGas: cap, requiredMaxBatchGas: cap + 1_750n, representable: false,
    });
});

test("policy validation leaves room for each supported input to fit by itself", () => {
    assert.throws(() => validateBatchBudgetPolicy({ ...policy, maxBatchGas: 6_500n }), /CallL2 cannot fit alone/);
    assert.throws(() => validateBatchBudgetPolicy({ ...policy, structuralGas: {
        ...policy.structuralGas, DeployFinalize: 19_001n,
    } }), /DeployFinalize cannot fit alone/);
    assert.throws(() => validateBatchBudgetPolicy({ ...policy, maxAuthorizedInputGas: 100_000_001n }), /native input envelope/);
});

test("the bounded window preserves the 64-input limit and rejects gaps", () => {
    const inputs = Array.from({ length: maxBatchInputs }, (_, i) => input(BigInt(i), "DeployStart"));
    const plan = selectBatchBudgetPrefix(policy, 0n, 65n, inputs);
    assert.equal(plan.end, 64n);
    assert.equal(plan.stopReason, "input-count-limit");
    assert.throws(() => selectBatchBudgetPrefix(policy, 0n, 65n, inputs.slice(0, -1)), /bounded window/);
    assert.throws(() => selectBatchBudgetPrefix(policy, 0n, 1n, [input(1n, "DeployStart")]), /ordinal/);
    assert.throws(() => selectBatchBudgetPrefix(policy, 0n, 1n, [input(0n, "Upgrade", 1n)]), /execution allowance/);
});

test("the exact batch cap can be reached without overflowing the remaining budget", () => {
    const cap = (1n << 64n) - 1n;
    const structuralGas = Object.fromEntries(inputKinds.map((kind) => [kind, 1n])) as Record<InputKind, bigint>;
    const limits = { maxBatchGas: cap, maxAuthorizedInputGas: 100n, batchOverheadGas: cap - 101n, structuralGas };
    const plan = selectBatchBudgetPrefix(limits, 0n, 2n, [input(0n, "CallL2", 100n), input(1n, "DeployStart")]);
    assert.equal(plan.end, 1n);
    assert.equal(plan.totalBatchGas, cap);
    assert.equal(plan.stopReason, "batch-gas-limit");
    assert.throws(() => validateBatchBudgetPolicy({ ...limits, maxBatchGas: cap + 1n }), /Invalid maximum batch gas/);
});

test("an empty cursor pays no overhead and a claim commits to its exact nonempty prefix", () => {
    const empty = selectBatchBudgetPrefix(policy, 22n, 22n, []);
    assert.equal(empty.batchOverheadGas, 0n);
    assert.throws(() => checkClaimedBatchGas(policy, 22n, 22n, [], 0n), /budgeted prefix/);
    const inputs = [input(22n, "Deposit", 5_000n)];
    // A valid short claim can leave later admitted inputs for a different batch.
    checkClaimedBatchGas(policy, 22n, 23n, inputs, 6_500n);
    assert.throws(() => checkClaimedBatchGas(policy, 22n, 23n, inputs, 5_000n), /budgeted prefix/);
    assert.throws(() => checkClaimedBatchGas(policy, 22n, 23n, inputs, 6_501n), /budgeted prefix/);
});
