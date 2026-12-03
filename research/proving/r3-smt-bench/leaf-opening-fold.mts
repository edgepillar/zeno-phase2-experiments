import { createHash } from "node:crypto";

export function hashOpening(tag: number, ...parts: Buffer[]): Buffer {
    const hash = createHash("sha3-256");
    hash.update(Buffer.of(tag));
    for (const part of parts) hash.update(part);
    return hash.digest();
}

type Opening = {
    readonly member: Buffer;
    readonly query: Buffer;
    readonly bitmap: Buffer;
    readonly siblings: readonly Buffer[];
    readonly payload: Buffer;
    readonly hashPayload: boolean;
    readonly proofBytes: number;
};

export function branchedOpenings(size: number, hashed: boolean): readonly [Opening, Opening] {
    const member = Buffer.alloc(32);
    member[0] = member[1] = 0x80;
    const neighborQuery = Buffer.from(member);
    neighborQuery[31] = 1;
    const samePrefix = Buffer.alloc(32);
    samePrefix[0] = 0x80;
    const value = Buffer.alloc(size, 2);
    function siblingLeaf(key: Buffer, fill: number) {
        const siblingValue = Buffer.alloc(32, fill);
        return hashOpening(0, key, hashed ? hashOpening(2, siblingValue) : siblingValue);
    }
    const bitmap = Buffer.of(0x80, 0x80);
    const siblings = [siblingLeaf(Buffer.alloc(32), 4), siblingLeaf(samePrefix, 3)];
    const base = 7 + bitmap.length + 32 * siblings.length;
    const neighborPayload = hashed ? hashOpening(2, value) : value;
    return [
        { member, query: member, bitmap, siblings, payload: value, hashPayload: hashed,
            proofBytes: base + 2 + size },
        { member, query: neighborQuery, bitmap, siblings, payload: neighborPayload, hashPayload: false,
            proofBytes: base + member.length + neighborPayload.length + (hashed ? 0 : 2) },
    ];
}

const zero = Buffer.alloc(32);

export function replayOpening(opening: Opening, hash = hashOpening): Buffer {
    const { member, query, bitmap, siblings, payload, hashPayload } = opening;
    let current = hash(0, member, hashPayload ? hash(2, payload) : payload);
    let index = siblings.length;
    for (let level = 8; level >= 0; level--) {
        const byte = Math.floor(level / 8);
        const mask = 0x80 >> (level % 8);
        const sibling = (bitmap[byte] & mask) !== 0 ? siblings[--index] : zero;
        current = (query[byte] & mask) === 0
            ? hash(1, current, sibling)
            : hash(1, sibling, current);
    }
    return current;
}
