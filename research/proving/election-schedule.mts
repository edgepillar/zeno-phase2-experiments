import { createHash } from "node:crypto";
import type { ElectionPillar } from "./election-roster.mts";

const goRandDigest = "e301d938fe5dbe4ef5ff52f31de68d2547c3ab50da5c95bb21c49ea983a817ab";
const registerLength = 607;
const registerLag = 273;
const int31Range = 2 ** 31;
const seedModulus = BigInt(int31Range - 1);
const slotSeconds = 10n;
const slotCount = 30;
const randomCount = 15;

type NewPermutation = (seed: bigint) => (length: number) => number[];

/** Load the seed constants for the pinned Go 1.25.14 math/rand compatibility stream. */
export function loadGoElectionPermutation(source: Buffer): NewPermutation {
    if (createHash("sha256").update(source).digest("hex") !== goRandDigest) {
        throw new Error("Unexpected Go math/rand source digest");
    }
    const seedTable = source.toString("utf8").match(/rngCooked\s+\[rngLen\]int64\s*=\s*\[\.\.\.\]int64\{([^}]+)\}/)?.[1];
    const cooked = seedTable?.match(/-?\d+/g)?.map(BigInt);
    if (cooked?.length !== registerLength) throw new Error("Invalid Go math/rand seed table");

    return (seed) => {
        const register = new BigUint64Array(registerLength);
        let value = BigInt.asIntN(64, seed) % seedModulus;
        if (value < 0n) value += seedModulus;
        if (value === 0n) value = 89_482_311n;
        for (let i = -20; i < registerLength; i++) {
            value = value * 48_271n % seedModulus;
            if (i < 0) continue;
            let word = value << 40n;
            value = value * 48_271n % seedModulus;
            word ^= value << 20n;
            value = value * 48_271n % seedModulus;
            register[i] = word ^ value ^ cooked[i];
        }
        let tap = 0;
        let feed = registerLength - registerLag;
        const nextInt31 = () => {
            tap = (tap + registerLength - 1) % registerLength;
            feed = (feed + registerLength - 1) % registerLength;
            register[feed] += register[tap];
            return Number((register[feed] >> 32n) & seedModulus);
        };

        return (length) => {
            if (!Number.isSafeInteger(length) || length < 0 || length >= int31Range) {
                throw new RangeError("Invalid election permutation length");
            }
            const order = new Array<number>(length);
            for (let i = 0; i < length; i++) {
                const choices = i + 1;
                const upper = int31Range - (int31Range % choices);
                // Go consumes a draw even when there is only one choice.
                let draw = nextInt31();
                while (draw >= upper) draw = nextInt31();
                const j = draw % choices;
                order[i] = j === i ? i : order[j];
                order[j] = i;
            }
            return order;
        };
    };
}

/** Recompute the pinned Go schedule from an already validated, canonically ordered roster. */
export function replayElectionSchedule(
    proofHeight: bigint, roster: readonly ElectionPillar[], newPermutation: NewPermutation,
): ElectionPillar[] {
    if (proofHeight <= 0n || proofHeight >= (1n << 64n) || roster.length === 0) {
        throw new RangeError("An election requires a proof height and a nonempty roster");
    }
    const ranked = roster.slice(0, slotCount);
    const rankedOrder = newPermutation(proofHeight)(ranked.length).map((index) => ranked[index]);
    let selected: ElectionPillar[];
    if (ranked.length < slotCount) {
        selected = Array.from({ length: slotCount }, (_, index) => rankedOrder[index % ranked.length]);
    } else {
        const rankedCount = slotCount - randomCount;
        const remaining = roster.slice(slotCount).concat(rankedOrder.slice(rankedCount));
        const promoted = newPermutation(proofHeight + 1n)(remaining.length).slice(0, randomCount);
        selected = rankedOrder.slice(0, rankedCount).concat(promoted.map((index) => remaining[index]));
    }
    return newPermutation(proofHeight)(slotCount).map((index) => selected[index]);
}

/** Identify the exact slot start used by the pinned Go producer lookup. */
export function electionSlotAt(genesisTime: bigint, timestamp: bigint): { tick: bigint; slot: number } {
    const elapsed = timestamp - genesisTime;
    if (genesisTime < 0n || elapsed < 0n || elapsed % slotSeconds !== 0n) {
        throw new RangeError("Momentum timestamp must be an election slot start");
    }
    const index = elapsed / slotSeconds;
    return { tick: index / BigInt(slotCount), slot: Number(index % BigInt(slotCount)) };
}
