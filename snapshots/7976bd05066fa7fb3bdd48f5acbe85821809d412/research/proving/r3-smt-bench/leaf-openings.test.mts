import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

const path = Buffer.alloc(32, 1);
const cost = (length: number) => 1 + Math.floor(length / 136);
const hash = (...parts: Buffer[]) => createHash("sha3-256").update(Buffer.concat(parts)).digest();

for (const [size, expected] of [
    [32, [41, 73, 71, 1, 2, 1]],
    [16 * 1024, [16393, 16425, 71, 121, 122, 1]],
] as const) {
    test(`measures singleton member and neighbor openings for ${size} bytes`, () => {
        const value = Buffer.alloc(size, 2);
        const valueDigest = hash(Buffer.of(2), value);
        const member = hash(Buffer.of(0), path, hash(Buffer.of(2), value));
        const neighbor = hash(Buffer.of(0), path, valueDigest);
        assert.deepEqual(member, neighbor);
        const raw = hash(Buffer.of(0), path, value);
        assert.notDeepEqual(raw, member);
        assert.deepEqual([
            7 + 2 + size, 7 + 32 + 2 + size, 7 + 32 + valueDigest.length,
            cost(33 + size), cost(1 + size) + cost(65), cost(65),
        ], expected);
    });
}
