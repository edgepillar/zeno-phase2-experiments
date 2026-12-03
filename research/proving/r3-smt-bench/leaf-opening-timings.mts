import { performance } from "node:perf_hooks";
import { branchedOpenings, replayOpening } from "./leaf-opening-fold.mts";

const operations = [];
for (const size of [32, 16384]) {
    for (const profile of ["raw", "prehashed"] as const) {
        const [member, neighbor] = branchedOpenings(size, profile === "prehashed");
        operations.push({ size, profile, kind: "member", opening: member });
        operations.push({ size, profile, kind: "neighbor", opening: neighbor });
    }
}
let sink: Buffer;
for (const { opening } of operations) {
    for (let i = 0; i < 256; i++) sink = replayOpening(opening);
}
for (let sample = 1; sample <= 5; sample++) {
    const order = sample % 2 === 1 ? operations : [...operations].reverse();
    for (const { size, profile, kind, opening } of order) {
        let operationsCompleted = 0;
        const start = performance.now();
        let elapsed: number;
        do {
            for (let i = 0; i < 32; i++) sink = replayOpening(opening);
            operationsCompleted += 32;
            elapsed = performance.now() - start;
        } while (elapsed < 120);
        console.log(JSON.stringify({ sample, size, profile, kind, operations: operationsCompleted,
            ns_per_opening: Math.round(elapsed * 1e6 / operationsCompleted) }));
    }
}
if (sink!.length !== 32) throw new Error("Expected a 32-byte root");
