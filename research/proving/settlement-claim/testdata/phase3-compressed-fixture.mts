import assert from "node:assert/strict";
import { createHash } from "node:crypto";

type Leaf = { path: Buffer; value: Buffer };
type Node = { digest: Buffer } & (
    { leaf: Leaf }
    | { left: Node | undefined; right: Node | undefined }
);

const zero = Buffer.alloc(32);

function bit(path: Buffer, depth: number): number {
    return (path[depth >>> 3] >>> (7 - (depth & 7))) & 1;
}

function hash(tag: number, left: Buffer, right?: Buffer): Buffer {
    const digest = createHash("sha3-256").update(Buffer.of(tag)).update(left);
    if (right) digest.update(right);
    return digest.digest();
}

/** Produce a member-only packet for the deterministic Phase 3 benchmark. */
export function generatePhase3Packet(
    profile: "ZMP1" | "ZMV1", leaves: readonly Leaf[], paths: readonly Buffer[],
) {
    const commitValues = profile === "ZMV1";

    function build(rows: readonly Leaf[], depth: number): Node | undefined {
        if (rows.length === 0) return undefined;
        if (rows.length === 1) {
            const leaf = rows[0];
            const digest = commitValues ? hash(3, leaf.path, hash(2, leaf.value)) : hash(0, leaf.path, leaf.value);
            return { digest, leaf };
        }
        assert(depth < 256, "Duplicate synthetic Phase 3 path");
        let cut = 0;
        while (cut < rows.length && bit(rows[cut].path, depth) === 0) cut++;
        const left = build(rows.slice(0, cut), depth + 1);
        const right = build(rows.slice(cut), depth + 1);
        return { digest: hash(1, left?.digest ?? zero, right?.digest ?? zero), left, right };
    }

    const root = build(leaves, 0);
    assert(root);
    const count = Buffer.alloc(2);
    count.writeUInt16BE(paths.length);
    const chunks: Buffer[] = [Buffer.from(profile, "ascii"), count];

    function open(node: Node | undefined, queries: readonly Buffer[], depth: number): void {
        assert(node && queries.length > 0, "Missing synthetic Phase 3 member");
        if ("leaf" in node) {
            assert(queries.length === 1 && node.leaf.path.equals(queries[0]));
            assert.equal(node.leaf.value.length, 32);
            chunks.push(Buffer.of(1), node.leaf.path, Buffer.of(0, 32), node.leaf.value);
            return;
        }
        let cut = 0;
        while (cut < queries.length && bit(queries[cut], depth) === 0) cut++;
        const sibling = cut === 0 ? node.left : cut === queries.length ? node.right : undefined;
        if (sibling) chunks.push(Buffer.of(0x11), sibling.digest);
        else chunks.push(Buffer.of(0x10));
        if (cut > 0) open(node.left, queries.slice(0, cut), depth + 1);
        if (cut < queries.length) open(node.right, queries.slice(cut), depth + 1);
    }

    open(root, paths, 0);
    return { root: root.digest, wire: Buffer.concat(chunks) };
}
