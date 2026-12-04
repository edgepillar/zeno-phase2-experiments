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
    // The raw leaf reaches a full rate block at 103 bytes and the value hash at 135.
    { size: 102, hashed: false, root: "18323d80221f005dc7c895c4068ce7da3901b94946f97be4c8e3b4f335910f78", bytes: [177, 209], permutations: [10, 10] },
    { size: 102, hashed: true, root: "aba1be70e310f403cdbe51ba1553a241a97bbf919e49f3d7a6b8a60eac5df1e8", bytes: [177, 137], permutations: [11, 10] },
    { size: 103, hashed: false, root: "edb8eda2e51390d51aca807fffa7e8e762e5f7f1723bfcfe2742bc9cccc0ae7c", bytes: [178, 210], permutations: [11, 11] },
    { size: 103, hashed: true, root: "07f9f8ec878e6a6eeab0515aba53131bbc241d7c6ee1729f9db38d0ff3bcb473", bytes: [178, 137], permutations: [11, 10] },
    { size: 104, hashed: false, root: "36c8d78d1fe42a404a97deb7535516428b4a1a8f5fd9973cb385ebc602c9f344", bytes: [179, 211], permutations: [11, 11] },
    { size: 104, hashed: true, root: "3fa06f444b4177ed86b50b5e48db2daaf47f4665aefef0e06dec171da4707d6a", bytes: [179, 137], permutations: [11, 10] },
    { size: 134, hashed: false, root: "06a152efbdc4ab2d506919eed4537b5081d1369f58b4758e11aa80aaa8414f43", bytes: [209, 241], permutations: [11, 11] },
    { size: 134, hashed: true, root: "184f960e75f0df08ce18e29971dc7f7b6f577e75e2b5d99e8103f89931e1bf7a", bytes: [209, 137], permutations: [11, 10] },
    { size: 135, hashed: false, root: "03b6cb6083110fa1b514fd58510faf79eae8f0a0294e3878c88ac5697db9bff1", bytes: [210, 242], permutations: [11, 11] },
    { size: 135, hashed: true, root: "93b2c82a5f1400b7d806913ebcb54a03893fa0ab564d0f7f8b8da73e653f6c76", bytes: [210, 137], permutations: [12, 10] },
    { size: 136, hashed: false, root: "ec405022e4ffb315ccfca7cb02a839073a010c3e070aeb76152a5c668ee561a2", bytes: [211, 243], permutations: [11, 11] },
    { size: 136, hashed: true, root: "8d2baa71e7a2a49aec514398028d5833af49ef53a74824c42ada8d229ab2b2dd", bytes: [211, 137], permutations: [12, 10] },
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
