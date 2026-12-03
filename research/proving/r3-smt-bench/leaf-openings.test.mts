import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { branchedOpenings, hashOpening, replayOpening } from "./leaf-opening-fold.mts";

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

const fixtures = [
    { size: 32, hashed: false, root: "99a66cafb50897be130efbaffc7adf5b8d3e69496ae1a52828c78a4aee64b287", bytes: [107, 139], permutations: [10, 10] },
    { size: 32, hashed: true, root: "5296de88cffe3e1e79bc577393d6131f9067c40d79ed6ba9e00610bc7ba8f34d", bytes: [107, 137], permutations: [11, 10] },
    { size: 16384, hashed: false, root: "052960237251e97bb8ac8e79ef0e9860a7d5a07f6c847482827724a62bdfafeb", bytes: [16459, 16491], permutations: [130, 130] },
    { size: 16384, hashed: true, root: "a9a6727a02a97d149e1d29e1867c4b9ba88bbecfa5d16b7616a637ef5564eaf0", bytes: [16459, 137], permutations: [131, 10] },
];

for (const fixture of fixtures) {
    const profile = fixture.hashed ? "prehashed" : "raw";
    test("measures depth-nine " + profile + " openings for " + fixture.size + " bytes", () => {
        for (const [index, opening] of branchedOpenings(fixture.size, fixture.hashed).entries()) {
            let permutations = 0;
            function measuredHash(tag: number, ...parts: Buffer[]) {
                permutations += cost(1 + parts.reduce((length, part) => length + part.length, 0));
                return hashOpening(tag, ...parts);
            }
            assert.equal(replayOpening(opening, measuredHash).toString("hex"), fixture.root);
            assert.equal(opening.proofBytes, fixture.bytes[index]);
            assert.equal(permutations, fixture.permutations[index]);
        }
    });
}
