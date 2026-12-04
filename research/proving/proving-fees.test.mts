import assert from "node:assert/strict";
import { test } from "node:test";
import { quoteProvingFee } from "./proving-fees.mts";
import {
    minimumSubmissionResources,
    quoteAdditionalFusionCollateral,
    sizeSubmitBatch,
    sizeSubmitValidityBatch,
} from "./submission-resources.mts";

const maxPending = (1n << 256n) - 1n;

function phase1Credit(total: bigint): bigint {
    return total - total * 30n / 100n;
}

test("R5 fee quotes match the first sufficient whole-unit rate", (t) => {
    let cases = 0;
    // Each ten-unit cycle repeats the rounding pattern for an active fee bucket.
    for (let pendingFees = 0n; pendingFees < 10n; pendingFees++) {
        const existingCredit = phase1Credit(pendingFees);
        let cost = 0n;
        while (cost <= 24n) {
            let minimumGross = 0n;
            while (phase1Credit(pendingFees + minimumGross) - existingCredit < cost) minimumGross++;
            for (let serviceUnits = 1n; serviceUnits <= 12n; serviceUnits++) {
                let rate = 0n;
                while (phase1Credit(pendingFees + rate * serviceUnits) - existingCredit < cost) rate++;
                const grossFee = rate * serviceUnits;
                assert.deepEqual(quoteProvingFee({ pendingFees, uncoveredCost: cost, serviceUnits, activeAtSettlement: true }), {
                    status: "quoted",
                    minimumAdditionalGross: minimumGross,
                    feePerUnit: rate,
                    grossFee,
                    additionalCredit: phase1Credit(pendingFees + grossFee) - existingCredit,
                });
                cases++;
            }
            cost++;
        }
    }
    t.diagnostic(`R5 oracle checked ${cases} fee quotes.`);
});

test("R5 quotes account for eligibility and the pending bucket limit", () => {
    assert.deepEqual(
        quoteProvingFee({ pendingFees: 9n, uncoveredCost: 1n, serviceUnits: 1n, activeAtSettlement: false }),
        { status: "no-eligible-credit" },
    );
    assert.deepEqual(
        quoteProvingFee({ pendingFees: maxPending, uncoveredCost: 0n, serviceUnits: 4n, activeAtSettlement: false }),
        { status: "quoted", minimumAdditionalGross: 0n, feePerUnit: 0n, grossFee: 0n, additionalCredit: 0n },
    );
    const pendingFees = maxPending - 1n;
    const uncoveredCost = phase1Credit(maxPending) - phase1Credit(pendingFees);
    assert.equal(uncoveredCost, 1n);
    assert.deepEqual(quoteProvingFee({ pendingFees, uncoveredCost, serviceUnits: 1n, activeAtSettlement: true }),
        { status: "quoted", minimumAdditionalGross: 1n, feePerUnit: 1n, grossFee: 1n, additionalCredit: 1n });
    assert.deepEqual(quoteProvingFee({ pendingFees, uncoveredCost, serviceUnits: 2n, activeAtSettlement: true }),
        { status: "pending-limit" });
});

test("R5 fallbacks size the actual candidate ABI independently of the R1 trial envelope", () => {
    const legacy = { sporkEnforced: false, frontier: { version: 1 }, availablePlasma: 0n };
    const examples = [
        { quote: sizeSubmitBatch(2_871), bytes: 2_948, plasma: 221_464n, fusedQsr: 106n, mixedQsr: 61n },
        { quote: sizeSubmitBatch(2_967), bytes: 3_044, plasma: 227_992n, fusedQsr: 109n, mixedQsr: 64n },
        { quote: sizeSubmitValidityBatch(0), bytes: 1_668, plasma: 134_424n, fusedQsr: 65n, mixedQsr: 20n },
        { quote: sizeSubmitValidityBatch(16), bytes: 3_204, plasma: 238_872n, fusedQsr: 114n, mixedQsr: 69n },
    ];

    for (const { quote, bytes, plasma, fusedQsr, mixedQsr } of examples) {
        assert.equal(quote.dataBytes, bytes);
        assert.equal("dataPlasma" in quote ? quote.dataPlasma : quote.basePlasma, plasma);
        for (const [workBudget, expectedQsr] of [[0n, fusedQsr], [94_500n, mixedQsr]]) {
            const limits = minimumSubmissionResources(plasma, legacy, workBudget);
            assert.equal(limits.status, "thresholds");
            const requiredFusion = limits.minimumAvailableFusionPlasma;
            assert.ok(requiredFusion !== null);
            const collateral = quoteAdditionalFusionCollateral(legacy, requiredFusion);
            assert.equal(collateral.additionalQsrBaseUnits, expectedQsr * 100_000_000n);
            assert.ok(collateral.projectedConfirmedFusionPlasma + workBudget >= plasma);
            assert.ok(collateral.projectedConfirmedFusionPlasma - 2_100n + workBudget < plasma);
        }
    }
});
