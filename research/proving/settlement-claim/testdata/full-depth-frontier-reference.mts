import assert from "node:assert/strict";
import { createHash } from "node:crypto";

type Leaf = { readonly path: Buffer; readonly value: Buffer };
type Tree = { readonly digest: Buffer } & (
    { readonly index: number }
    | { readonly left: Tree | undefined; readonly right: Tree | undefined }
);

const depthLimit = 256;
const zero = Buffer.alloc(32);
const present32 = Buffer.of(1, 0, 0, 0, 32);
const rowBytes = 32 + present32.length + 32;

function bit(path: Buffer, depth: number): number {
    return (path[depth >>> 3] >>> (7 - (depth & 7))) & 1;
}

function hash(left: Buffer, right: Buffer): Buffer {
    return createHash("sha3-256").update(left).update(right).digest();
}

function partition(first: number, end: number, goesLeft: (i: number) => boolean): number {
    while (first < end) {
        const mid = first + Math.floor((end - first) / 2);
        if (goesLeft(mid)) first = mid + 1;
        else end = mid;
    }
    return first;
}

/** Encode the full-depth sparse witness from the same sorted Phase 3 fixture. */
export function fullDepthFrontier(leaves: readonly Leaf[], selected: readonly number[], expectedRoot: Buffer) {
    assert(leaves.length === 4096 && selected.length === 930);
    assert(leaves.every(({ path, value }, i) => path.length === 32 && value.length === 32 &&
        (i === 0 || Buffer.compare(leaves[i - 1].path, path) < 0)), "Invalid Phase 3 leaves");
    assert(selected.every((index, i) => Number.isInteger(index) && index >= 0 && index < leaves.length &&
        (i === 0 || selected[i - 1] < index)), "Invalid Phase 3 query indices");

    function build(first: number, end: number, depth: number): Tree | undefined {
        if (first === end) return undefined;
        if (first + 1 === end) {
            const { path, value } = leaves[first];
            let digest = hash(path, value);
            for (let level = depthLimit - 1; level >= depth; level--) {
                digest = bit(path, level) ? hash(zero, digest) : hash(digest, zero);
            }
            return { index: first, digest };
        }
        const cut = partition(first, end, (i) => bit(leaves[i].path, depth) === 0);
        const left = build(first, cut, depth + 1);
        const right = build(cut, end, depth + 1);
        return { left, right, digest: hash(left?.digest ?? zero, right?.digest ?? zero) };
    }

    const root = build(0, leaves.length, 0);
    assert(root?.digest.equals(expectedRoot), "Full-depth fixture root mismatch");
    const frontier: (Buffer | undefined)[] = [];
    let branchHashes = 0;

    function collect(node: Tree | undefined, first: number, end: number, depth: number): void {
        if (first === end) {
            frontier.push(node?.digest);
            return;
        }
        assert(node, "Selected path is missing from the Phase 3 fixture");
        if ("index" in node) {
            assert(first + 1 === end && selected[first] === node.index);
            // Every virtual sibling below a singleton is zero. These consecutive
            // frontier openings have the same encoding on either side of the path.
            for (let level = depth; level < depthLimit; level++) frontier.push(undefined);
            branchHashes += depthLimit - depth;
            return;
        }
        const cut = partition(first, end, (i) => bit(leaves[selected[i]].path, depth) === 0);
        collect(node.left, first, cut, depth + 1);
        collect(node.right, cut, end, depth + 1);
        branchHashes++;
    }

    collect(root, 0, selected.length, 0);
    const bitmap = Buffer.alloc(Math.ceil(frontier.length / 8));
    const opaque: Buffer[] = [];
    frontier.forEach((digest, i) => {
        if (digest) {
            assert(!digest.equals(zero), "Noncanonical zero sibling");
            bitmap[i >>> 3] |= 0x80 >>> (i & 7);
            opaque.push(digest);
        }
    });
    const count = Buffer.alloc(2);
    count.writeUInt16BE(selected.length);
    const slots = Buffer.alloc(4);
    slots.writeUInt32BE(frontier.length);
    const rows = selected.map((i) => Buffer.concat([leaves[i].path, present32, leaves[i].value]));
    const input = Buffer.concat([expectedRoot, count, ...rows, slots, bitmap, ...opaque]);
    return {
        input,
        frontierSlots: frontier.length,
        opaqueSiblings: opaque.length,
        // All leaf and branch inputs here are 64 bytes and cost one permutation.
        sha3Permutations: branchHashes + selected.length,
    };
}

/** Authenticate the benchmark's full-depth witness with fixed 32-byte member values. */
export function verifyFullDepthFrontier(input: Buffer, pinnedRoot: Buffer) {
    assert(input.length >= 38 && input.length <= 1 << 20, "Invalid full-depth benchmark input size");
    assert(input.subarray(0, 32).equals(pinnedRoot), "Full-depth benchmark root pin mismatch");
    const count = input.readUInt16BE(32);
    assert(count > 0 && count <= 1024, "Invalid full-depth benchmark query count");
    const rowsEnd = 34 + count * rowBytes;
    assert(input.length >= rowsEnd + 4, "Incomplete full-depth benchmark rows");
    const rows: Leaf[] = [];
    for (let offset = 34; offset < rowsEnd; offset += rowBytes) {
        const path = input.subarray(offset, offset + 32);
        const valueStart = offset + 32 + present32.length;
        assert(input.subarray(offset + 32, valueStart).equals(present32), "Expected a 32-byte member");
        assert(rows.length === 0 || Buffer.compare(rows[rows.length - 1].path, path) < 0, "Unsorted full-depth benchmark paths");
        rows.push({ path, value: input.subarray(valueStart, offset + rowBytes) });
    }

    const slots = input.readUInt32BE(rowsEnd);
    assert(slots > 0 && slots <= count * depthLimit, "Invalid full-depth frontier size");
    const bitmapStart = rowsEnd + 4;
    const bitmapEnd = bitmapStart + Math.ceil(slots / 8);
    assert(bitmapEnd <= input.length, "Incomplete full-depth frontier bitmap");
    if (slots % 8 !== 0) {
        assert.equal(input[bitmapEnd - 1] & (0xff >>> (slots % 8)), 0, "Nonzero full-depth bitmap padding");
    }
    let slot = 0;
    let siblingStart = bitmapEnd;
    let sha3Permutations = 0;

    function fold(first: number, end: number, depth: number): Buffer {
        if (first === end) {
            assert(slot < slots, "Incomplete full-depth frontier");
            const index = slot++;
            if ((input[bitmapStart + (index >>> 3)] & (0x80 >>> (index & 7))) === 0) return zero;
            const siblingEnd = siblingStart + 32;
            assert(siblingEnd <= input.length, "Incomplete full-depth frontier sibling");
            const sibling = input.subarray(siblingStart, siblingEnd);
            siblingStart = siblingEnd;
            assert(!sibling.equals(zero), "Noncanonical full-depth zero sibling");
            return sibling;
        }
        if (depth === depthLimit) {
            assert.equal(end, first + 1);
            sha3Permutations++;
            return hash(rows[first].path, rows[first].value);
        }
        const cut = partition(first, end, (i) => bit(rows[i].path, depth) === 0);
        const left = fold(first, cut, depth + 1);
        const right = fold(cut, end, depth + 1);
        if (left.equals(zero) && right.equals(zero)) return zero;
        sha3Permutations++;
        return hash(left, right);
    }

    const root = fold(0, rows.length, 0);
    assert.equal(slot, slots, "Unused full-depth frontier slots");
    assert.equal(siblingStart, input.length, "Trailing full-depth frontier bytes");
    assert(root.equals(pinnedRoot), "Full-depth frontier root mismatch");
    return { rows, sha3Permutations };
}
