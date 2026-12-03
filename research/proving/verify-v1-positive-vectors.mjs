import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readSync } from "node:fs";
import fieldVectors from "./v1-negative-vectors.json" with { type: "json" };

const vectorBytes = 41_255;
const vectorSha256 = "d57aa52a683b2b768de16e6212058af9079125aca54feb2fdf007e9ba8c5568f";
const depthLimit = 256;
const empty = Buffer.alloc(32);
const sha3 = (left, right) => createHash("sha3-256").update(left).update(right).digest();
const positionOf = (key) => BigInt("0x" + key);
const proofCases = {
    inclusion: "expected_inclusion_proof",
    absence: "expected_non_inclusion_proof",
};

function readPinnedVectors() {
    const buffer = Buffer.alloc(vectorBytes + 1);
    let received = 0;
    while (received < buffer.length) {
        const count = readSync(0, buffer, received, buffer.length - received, null);
        if (count === 0) break;
        received += count;
    }
    assert.equal(received, vectorBytes, "Expected the pinned Phase 1 positive vectors on stdin");
    const raw = buffer.subarray(0, received);
    assert.equal(createHash("sha256").update(raw).digest("hex"), vectorSha256);
    return JSON.parse(raw).vectors;
}

function buildTree(state) {
    const levels = Array.from({ length: depthLimit + 1 }, () => new Map());
    const leaf = levels[depthLimit];
    for (const [key, value] of Object.entries(state)) {
        leaf.set(positionOf(key), sha3(Buffer.from(key, "hex"), Buffer.from(value, "hex")));
    }

    for (let depth = depthLimit; depth > 0; depth--) {
        const nodes = levels[depth];
        for (const index of new Set(Array.from(nodes.keys(), (index) => index >> 1n))) {
            const left = index << 1n;
            levels[depth - 1].set(index, sha3(nodes.get(left) ?? empty, nodes.get(left | 1n) ?? empty));
        }
    }
    return levels;
}

function serializeProof(levels, state, key) {
    const value = Object.hasOwn(state, key) ? Buffer.from(state[key], "hex") : null;
    const path = Buffer.from(key, "hex");
    let position = positionOf(key);
    const bitmap = Buffer.alloc(32);
    const siblings = [];
    const leaf = levels[depthLimit].get(position) ?? empty;
    for (let i = 0; i < depthLimit; i++) {
        const sibling = levels[depthLimit - i].get(position ^ 1n);
        if (sibling !== undefined && !sibling.equals(empty)) {
            bitmap[i >>> 3] |= 0x80 >>> (i & 7);
            siblings.push(sibling);
        }
        position >>= 1n;
    }

    const count = Buffer.alloc(2);
    count.writeUInt16BE(siblings.length);
    const fields = [Buffer.of(value === null ? 0 : 1), path, leaf, bitmap, count, ...siblings];
    if (value !== null) {
        const size = Buffer.alloc(4);
        size.writeUInt32BE(value.length);
        fields.push(size, value);
    }
    return Buffer.concat(fields);
}

function assertStoredSibling(sibling) {
    assert.equal(sibling.length, empty.length, "Expected a 32-byte stored sibling");
    assert(!sibling.equals(empty), "Stored sibling must be nonzero");
}

function decodeProofRoot(bytes, key, present) {
    const headerBytes = 99;
    assert(bytes.length >= headerBytes, "Incomplete proof header");
    assert.equal(bytes[0], Number(present), "Unexpected proof flags");
    const path = bytes.subarray(1, 33);
    assert.equal(path.toString("hex"), key, "Unexpected proof key");
    const leaf = bytes.subarray(33, 65);
    const bitmap = bytes.subarray(65, 97);
    const count = bytes.readUInt16BE(97);
    let setBits = 0;
    for (let i = 0; i < depthLimit; i++) {
        if ((bitmap[i >>> 3] & (0x80 >>> (i & 7))) !== 0) setBits++;
    }
    assert.equal(count, setBits, "Sibling count differs from the bitmap");
    const siblingEnd = headerBytes + count * empty.length;
    assert(bytes.length >= siblingEnd, "Incomplete sibling list");
    for (let offset = headerBytes; offset < siblingEnd; offset += empty.length) {
        assertStoredSibling(bytes.subarray(offset, offset + empty.length));
    }

    if (present) {
        const valueOffset = siblingEnd + 4;
        assert(bytes.length >= valueOffset, "Missing value length");
        assert.equal(bytes.length - valueOffset, bytes.readUInt32BE(siblingEnd), "Unexpected value length");
        assert(leaf.equals(sha3(path, bytes.subarray(valueOffset))), "Leaf digest differs from the value");
    } else {
        assert.equal(bytes.length, siblingEnd, "Unexpected absence proof tail");
        assert(leaf.equals(empty), "Expected an empty absence leaf");
    }

    let root = leaf;
    let position = positionOf(key);
    let siblingOffset = headerBytes;
    for (let i = 0; i < depthLimit; i++) {
        let sibling = empty;
        if ((bitmap[i >>> 3] & (0x80 >>> (i & 7))) !== 0) {
            sibling = bytes.subarray(siblingOffset, siblingOffset + empty.length);
            siblingOffset += empty.length;
        }
        if (!root.equals(empty) || !sibling.equals(empty)) {
            root = (position & 1n) === 0n ? sha3(root, sibling) : sha3(sibling, root);
        }
        position >>= 1n;
    }
    assert.equal(siblingOffset, siblingEnd, "Unused stored sibling");
    return root;
}

// Exercise the stored-field rule independently of the serialized proof format.
assert.equal(fieldVectors.schema, "zeno:smt-v1-field-vectors:v1");
for (const { id, field, input_hex: inputHex, expected } of fieldVectors.vectors) {
    assert.equal(field, "siblings[0]", id);
    assert.match(inputHex, /^[0-9a-f]{64}$/, id);
    assert.equal(expected, "MALFORMED_STORED_SIBLING", id);
    assert.throws(() => assertStoredSibling(Buffer.from(inputHex, "hex")), /Stored sibling must be nonzero/, id);
}

const vectors = readPinnedVectors();
const checks = { roots: 0, inclusion: 0, absence: 0 };
let decoded = 0;
let leafHashChecks = 0;
for (const vector of vectors) {
    if (vector.resulting_state === undefined || vector.expected_root === undefined) continue;
    const levels = buildTree(vector.resulting_state);
    assert.equal((levels[0].get(0n) ?? empty).toString("hex"), vector.expected_root, vector.id);
    checks.roots++;
    for (const [key, digest] of Object.entries(vector.expected_leaf_hashes ?? {})) {
        const leaf = levels[depthLimit].get(positionOf(key));
        assert.equal(leaf?.toString("hex"), digest, `${vector.id} leaf ${key}`);
        leafHashChecks++;
    }
    for (const [kind, field] of Object.entries(proofCases)) {
        const proof = vector[field];
        if (proof === undefined) continue;
        assert.equal(proof.present, kind === "inclusion", vector.id);
        assert.equal(serializeProof(levels, vector.resulting_state, proof.key).toString("hex"), proof.serialized, vector.id);
        const decodedRoot = decodeProofRoot(Buffer.from(proof.serialized, "hex"), proof.key, proof.present);
        assert.equal(decodedRoot.toString("hex"), vector.expected_root, vector.id);
        checks[kind]++;
        decoded++;
    }
}
assert.deepEqual(checks, { roots: 16, inclusion: 11, absence: 6 });
assert.equal(decoded, 17);
assert.equal(leafHashChecks, 26);

const emptyTree = vectors.find(({ id }) => id === "SMT-001");
assert.deepEqual(emptyTree.resulting_state, {});
const lookupKey = Buffer.alloc(32, 0xa5);
// The empty-tree absence proof has only the fixed 99-byte header.
const expectedEmptyProof = Buffer.alloc(99);
lookupKey.copy(expectedEmptyProof, 1);
const keyHex = lookupKey.toString("hex");
const emptyProof = serializeProof(buildTree(emptyTree.resulting_state), emptyTree.resulting_state, keyHex);
assert.deepEqual(emptyProof, expectedEmptyProof);
assert.equal(decodeProofRoot(expectedEmptyProof, keyHex, false).toString("hex"), emptyTree.expected_root);

console.log(JSON.stringify({
    vectorSha256, vectors: vectors.length, checks, decoded, leafHashChecks,
    emptyTreeAbsenceProofBytes: emptyProof.length,
    storedSiblingFieldChecks: fieldVectors.vectors.length,
}));
