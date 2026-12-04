import { createHash } from "node:crypto";

const rawMagic = Buffer.from("ZMP1", "ascii");
const valueMagic = Buffer.from("ZMV1", "ascii");
const headerSize = rawMagic.length + 2;
const hashSize = 32;
const maxDepth = 256;
const maxPaths = 1024;
const maxValueSize = 16 * 1024;
const maxBytesPerPath = maxDepth * (1 + hashSize) + 1 + hashSize + 2 + maxValueSize;
const emptyOpcode = 0x00;
const leafOpcode = 0x01;
const neighborOpcode = 0x02;
const branchOpcode = 0x10;
const siblingOpcode = 0x11;
const rawLeafTag = Buffer.of(0);
const branchTag = Buffer.of(1);
const valueTag = Buffer.of(2);
const valueLeafTag = Buffer.of(3);
const zero = Buffer.alloc(hashSize);
const empty = { digest: zero };

type Subtree = { digest: Buffer; leaf?: true };
export type CompressedProofResult = { present: false } | { present: true; value: Buffer };

function bitAt(path: Buffer, depth: number): number {
    return (path[depth >> 3] >> (7 - (depth & 7))) & 1;
}

function hash(...parts: Buffer[]): Buffer {
    const digest = createHash("sha3-256");
    for (const part of parts) digest.update(part);
    return digest.digest();
}

// The caller supplies the trusted raw-profile root and sorted, prehashed paths.
export function verifyCompressedMultiProof(root: Buffer, paths: readonly Buffer[], wire: Buffer): CompressedProofResult[] {
    return verify(root, paths, wire, false);
}

// Verify the value-committed profile against its own trusted root.
export function verifyValueCommittedMultiProof(root: Buffer, paths: readonly Buffer[], wire: Buffer): CompressedProofResult[] {
    return verify(root, paths, wire, true);
}

function verify(root: Buffer, paths: readonly Buffer[], wire: Buffer, commitValues: boolean): CompressedProofResult[] {
    if (root.length !== hashSize || paths.length < 1 || paths.length > maxPaths) throw new Error("Invalid root or path count");
    for (let i = 0; i < paths.length; i++) {
        if (paths[i].length !== hashSize || (i > 0 && Buffer.compare(paths[i - 1], paths[i]) >= 0)) {
            throw new Error("Paths must be strictly increasing 32-byte values");
        }
    }
    const magic = commitValues ? valueMagic : rawMagic;
    if (wire.length < headerSize || wire.length > headerSize + paths.length * maxBytesPerPath ||
        !wire.subarray(0, magic.length).equals(magic) || wire.readUInt16BE(magic.length) !== paths.length) {
        throw new Error("Invalid compressed multiproof header");
    }

    const results: CompressedProofResult[] = Array.from({ length: paths.length }, () => ({ present: false }));
    let offset = headerSize;

    function take(size: number): Buffer {
        if (offset + size > wire.length) throw new Error("Incomplete compressed multiproof");
        const data = wire.subarray(offset, offset + size);
        offset += size;
        return data;
    }

    function openLeaf(opcode: number, first: number, end: number, depth: number): Subtree {
        const path = take(hashSize);
        for (let level = 0; level < depth; level++) {
            if (bitAt(path, level) !== bitAt(paths[first], level)) throw new Error("Leaf prefix mismatch");
        }
        let match = first;
        while (match < end && !path.equals(paths[match])) match++;
        const member = match < end;
        if (opcode === neighborOpcode) {
            if (!commitValues || member) throw new Error("Invalid neighbor opening");
            return { digest: hash(valueLeafTag, path, take(hashSize)), leaf: true };
        }
        if (commitValues && !member) throw new Error("Expected a neighbor digest");
        const length = take(2).readUInt16BE(0);
        if (length > maxValueSize) throw new Error("Value exceeds the opening limit");
        const value = take(length);
        if (member) results[match] = { present: true, value };
        const digest = commitValues ? hash(valueLeafTag, path, hash(valueTag, value)) : hash(rawLeafTag, path, value);
        return { digest, leaf: true };
    }

    function openNode(first: number, end: number, depth: number): Subtree {
        const opcode = take(1)[0];
        if (opcode === emptyOpcode) return empty;
        if (opcode === leafOpcode || opcode === neighborOpcode) return openLeaf(opcode, first, end, depth);
        if (depth >= maxDepth || (opcode !== branchOpcode && opcode !== siblingOpcode)) {
            throw new Error("Invalid compressed multiproof node");
        }
        let cut = first;
        while (cut < end && bitAt(paths[cut], depth) === 0) cut++;
        let left: Subtree = empty;
        let right: Subtree = empty;
        if (opcode === siblingOpcode) {
            if (cut !== first && cut !== end) throw new Error("Sibling supplied for a queried subtree");
            const digest = take(hashSize);
            if (digest.equals(zero)) throw new Error("Noncanonical zero sibling");
            if (cut === first) left = { digest };
            else right = { digest };
        }
        if (cut > first) left = openNode(first, cut, depth + 1);
        if (cut < end) right = openNode(cut, end, depth + 1);
        if ((left.digest.equals(zero) && (right.digest.equals(zero) || right.leaf)) ||
            (right.digest.equals(zero) && left.leaf)) {
            throw new Error("Noncanonical compressed branch");
        }
        return { digest: hash(branchTag, left.digest, right.digest) };
    }

    const tree = openNode(0, paths.length, 0);
    if (offset !== wire.length) throw new Error("Trailing compressed multiproof bytes");
    if (!tree.digest.equals(root)) throw new Error("Compressed multiproof root mismatch");
    return results.map(result => result.present ? { present: true, value: Buffer.from(result.value) } : result);
}
