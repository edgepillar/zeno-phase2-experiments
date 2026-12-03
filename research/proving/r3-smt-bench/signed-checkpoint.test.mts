import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import test from "node:test";
import { prepareV1StateProjection } from "../election-state-projection.mts";
import { computeFullDepthStateRoot } from "../full-depth-state-root.mts";
import type { StatePathValue } from "../full-depth-state-root.mts";
import { hashOpening } from "./leaf-opening-fold.mts";

import checkpoint from "./signed-checkpoint-fixture.json" with { type: "json" };

function projectedRows() {
    // The 128 retained synthetic account-store rows from node-projection-results.json.
    return Array.from({ length: 128 }, (_, index) => {
        const key = Buffer.alloc(30);
        key[0] = 3;
        key[21] = 3 + index % 2;
        key.writeBigUInt64BE(BigInt(index), 22);
        const value = Buffer.alloc(index % 2 === 0 ? 8 : 64);
        for (let offset = 0; offset < value.length; offset += 8) {
            value.writeBigUInt64BE(BigInt(index + 1), offset);
        }
        return { key, value };
    });
}

function proposedRoot(rows: readonly StatePathValue[], depth = 0): Buffer {
    if (rows.length === 0) return Buffer.alloc(32);
    if (rows.length === 1) {
        const { path, value } = rows[0];
        return hashOpening(0, path, hashOpening(2, value));
    }

    const mask = 0x80 >> (depth % 8);
    const left = rows.filter(({ path }) => (path[depth >>> 3] & mask) === 0);
    const right = rows.filter(({ path }) => (path[depth >>> 3] & mask) !== 0);
    return hashOpening(1, proposedRoot(left, depth + 1), proposedRoot(right, depth + 1));
}

test("derives the proposed R3 root from a signed synthetic V1 checkpoint", (t) => {
    const identity = Buffer.from(checkpoint.identity, "hex");
    const archivedRoot = Buffer.from(checkpoint.v1Root, "hex");
    const publicKey = createPublicKey({ key: Buffer.from(checkpoint.publicKey, "hex"), format: "der", type: "spki" });
    const signature = Buffer.from(checkpoint.signature, "hex");
    const height = Buffer.alloc(8);
    height.writeBigUInt64BE(BigInt(checkpoint.height));
    const domain = Buffer.from(checkpoint.domain + "\0");
    const archive = Buffer.concat([domain, height, identity, archivedRoot]);
    assert(verify(null, archive, publicKey, signature));

    const rows = prepareV1StateProjection(projectedRows(), { maxLeaves: 128, maxBytes: 8448 });
    assert.equal(rows.length, 128);
    const legacy = computeFullDepthStateRoot(rows);
    const compressed = proposedRoot(rows);
    assert.deepEqual(legacy, archivedRoot);
    assert.equal(compressed.toString("hex"), checkpoint.proposedRoot);
    assert.deepEqual(Buffer.concat([domain, height, identity, legacy]), archive);
    t.diagnostic("SMT_SIGNED_CHECKPOINT " + JSON.stringify({
        rows: rows.length,
        value_bytes: rows.reduce((total, { value }) => total + value.length, 0),
        v1_root: legacy.toString("hex"),
        proposed_root: compressed.toString("hex"),
        signed_message_sha256: createHash("sha256").update(archive).digest("hex"),
    }));
});
