import { createHash } from "node:crypto";

export type StatePathValue = { readonly path: Buffer; readonly value: Buffer };
type Leaf = { readonly path: Buffer; readonly digest: Buffer };
type PaddedLeaf = { readonly level: number; readonly digest: Buffer; readonly root: Buffer };
type LeafPaddingCache = { readonly previous: ReadonlyMap<string, PaddedLeaf>; readonly next: Map<string, PaddedLeaf> };

const depth = 256;
const zero = Buffer.alloc(32);

function digest(left: Buffer, right: Buffer): Buffer {
    return createHash("sha3-256").update(left).update(right).digest();
}

function bit(path: Buffer, level: number): number {
    return (path[level >>> 3] >>> (7 - (level & 7))) & 1;
}

function padPath(root: Buffer, path: Buffer, from: number, level: number): Buffer {
    for (let i = from - 1; i >= level; i--) {
        root = bit(path, i) === 0 ? digest(root, zero) : digest(zero, root);
    }
    return root;
}

function fold(leaves: readonly Leaf[], start: number, end: number, level: number, cache?: LeafPaddingCache): Buffer {
    const first = leaves[start];
    if (start + 1 === end) {
        if (!cache) return padPath(first.digest, first.path, depth, level);
        const path = first.path.toString("hex");
        const previous = cache.previous.get(path);
        const padded = previous?.level === level && previous.digest.equals(first.digest) ? previous : {
            level, digest: first.digest, root: padPath(first.digest, first.path, depth, level),
        };
        cache.next.set(path, padded);
        return padded.root;
    }

    const last = leaves[end - 1];
    let branch = level;
    while (branch < depth && bit(first.path, branch) === bit(last.path, branch)) branch++;

    let root = first.digest;
    if (branch < depth) {
        let low = start + 1;
        let high = end - 1;
        while (low < high) {
            const mid = low + Math.floor((high - low) / 2);
            if (bit(leaves[mid].path, branch) === 0) low = mid + 1;
            else high = mid;
        }
        root = digest(fold(leaves, start, low, branch + 1, cache), fold(leaves, low, end, branch + 1, cache));
    }
    return padPath(root, first.path, branch, level);
}

function computeRoot(rows: readonly StatePathValue[], cache?: LeafPaddingCache): Buffer {
    if (rows.length === 0) return Buffer.from(zero);
    const leaves = rows.map(({ path, value }) => ({ path, digest: digest(path, value) }));
    return fold(leaves, 0, leaves.length, 0, cache);
}

/** Recompute the untagged full-depth root over sorted, distinct 32-byte paths. */
export function computeFullDepthStateRoot(rows: readonly StatePathValue[]): Buffer {
    return computeRoot(rows);
}

/** Reuse leaf padding from the previous reconstruction when path, digest and depth agree. */
export function createFullDepthStateRootRebuilder(): (rows: readonly StatePathValue[]) => Buffer {
    let previous = new Map<string, PaddedLeaf>();
    return (rows) => {
        const next = new Map<string, PaddedLeaf>();
        const root = computeRoot(rows, { previous, next });
        previous = next;
        // A singleton returns its cached root directly from the fold.
        return Buffer.from(root);
    };
}
