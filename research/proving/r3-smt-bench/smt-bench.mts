import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { pathToFileURL } from "node:url";

const [sdkDir, verifierFile, mode] = process.argv.slice(2);
assert(sdkDir && verifierFile,
    "Usage: node smt-bench.mts <sdk-directory> <local-sdk-verifier-bundle> [--correctness-only | --wire-timings-only]");
assert(mode === undefined || mode === "--correctness-only" || mode === "--wire-timings-only");
const measureWire = mode === "--wire-timings-only";
const sdkRequire = createRequire(resolve(sdkDir, "package.json"));
const { sha3_256 } = sdkRequire("@noble/hashes/sha3") as { sha3_256(input: Uint8Array): Uint8Array };
const zero: Uint8Array = new Uint8Array(32);
const depthLimit = 256;
const profiles = ["full", "compressed", "prehashed"] as const;

type Profile = (typeof profiles)[number];
type Entry = { path: Uint8Array; value: Uint8Array };
type TreeNode = {
    sum: Uint8Array;
    leaf?: Entry;
    left?: TreeNode | null;
    right?: TreeNode | null;
};
type Trace = { leaf: Entry; siblings: Uint8Array[] };
type Counts = {
    leaf_hashes: number;
    value_hashes?: number;
    branch_hashes: number;
    singleton_padding: number;
    permutations: number;
};

const newCounts = (): Counts => ({ leaf_hashes: 0, branch_hashes: 0, singleton_padding: 0, permutations: 0 });
const pathBit = (path: Uint8Array, level: number) => (path[level >> 3] >> (7 - (level % 8))) & 1;
const root = (node: TreeNode | null | undefined) => node?.sum ?? zero;
const hex = (data: Uint8Array) => Buffer.from(data).toString("hex");
const bytes = (data: string) => Uint8Array.from(Buffer.from(data, "hex"));

class TreeHash {
    readonly profile: Profile;
    readonly stats: Counts | undefined;

    constructor(profile: Profile, stats?: Counts) {
        this.profile = profile;
        this.stats = stats;
    }

    valueHash(value: Uint8Array): Uint8Array {
        const taggedValue = new Uint8Array(1 + value.length);
        taggedValue[0] = 2;
        taggedValue.set(value, 1);
        if (this.stats) {
            this.stats.value_hashes = (this.stats.value_hashes ?? 0) + 1;
            this.stats.permutations += 1 + Math.floor(taggedValue.length / 136);
        }
        return sha3_256(taggedValue);
    }

    leaf(e: Entry): Uint8Array {
        return this.leafPayload(e.path, this.profile === "prehashed" ? this.valueHash(e.value) : e.value);
    }

    leafPayload(path: Uint8Array, payload: Uint8Array): Uint8Array {
        const prefix = this.profile === "full" ? 0 : 1;
        const preimage = new Uint8Array(prefix + 32 + payload.length);
        preimage.set(path, prefix);
        preimage.set(payload, prefix + 32);
        if (this.stats) {
            this.stats.leaf_hashes++;
            this.stats.permutations += 1 + Math.floor(preimage.length / 136);
        }
        return sha3_256(preimage);
    }

    branch(left: Uint8Array, right: Uint8Array): Uint8Array {
        if (left === zero && right === zero) return zero;
        const prefix = this.profile === "full" ? 0 : 1;
        const preimage = new Uint8Array(prefix + 64);
        if (prefix !== 0) preimage[0] = 1;
        preimage.set(left, prefix);
        preimage.set(right, prefix + 32);
        if (this.stats) {
            this.stats.branch_hashes++;
            this.stats.permutations++;
        }
        return sha3_256(preimage);
    }

    fold(path: Uint8Array, sum: Uint8Array, sibling: Uint8Array, level: number): Uint8Array {
        return pathBit(path, level) === 0 ? this.branch(sum, sibling) : this.branch(sibling, sum);
    }

    terminal(leaf: Entry, depth: number): Uint8Array {
        let sum = this.leaf(leaf);
        if (this.profile === "full") {
            if (this.stats) this.stats.singleton_padding += depthLimit - depth;
            for (let level = depthLimit - 1; level >= depth; level--) {
                sum = this.fold(leaf.path, sum, zero, level);
            }
        }
        return sum;
    }

    build(entries: Entry[], start = 0, end = entries.length, depth = 0): TreeNode | null {
        const size = end - start;
        if (size === 0) return null;
        if (size === 1) return { leaf: entries[start], sum: this.terminal(entries[start], depth) };
        let lo = start;
        let hi = end;
        while (lo < hi) {
            const mid = (lo + hi) >>> 1;
            if (pathBit(entries[mid].path, depth) === 0) lo = mid + 1;
            else hi = mid;
        }
        const left = this.build(entries, start, lo, depth + 1);
        const right = this.build(entries, lo, end, depth + 1);
        return { left, right, sum: this.branch(root(left), root(right)) };
    }

    replay(trace: Trace): Uint8Array {
        return this.foldTrace(trace.leaf.path, this.terminal(trace.leaf, trace.siblings.length), trace.siblings);
    }

    replayNeighbor(trace: NeighborTrace): Uint8Array {
        return this.foldTrace(trace.query, this.leafPayload(trace.path, trace.payload), trace.siblings);
    }

    // Copy the changed path and lift surviving singleton children.
    updatePrehashed(node: TreeNode | null, path: Uint8Array, value: Uint8Array | null, depth = 0): TreeNode | null {
        if (!node || node.leaf) {
            if (!node || (node.leaf && Buffer.compare(node.leaf.path, path) === 0)) {
                if (value === null) return null;
                const leaf = { path, value };
                return { leaf, sum: this.leaf(leaf) };
            }
            if (value === null) return node;
            assert(node.leaf);
            const pair = [node.leaf, { path, value }].sort((a, b) => Buffer.compare(a.path, b.path));
            return this.build(pair, 0, pair.length, depth);
        }
        let { left = null, right = null } = node;
        if (pathBit(path, depth) === 0) left = this.updatePrehashed(left, path, value, depth + 1);
        else right = this.updatePrehashed(right, path, value, depth + 1);
        if (left === node.left && right === node.right) return node;
        if (!left && (!right || right.leaf)) return right;
        if (!right && left?.leaf) return left;
        return { left, right, sum: this.branch(root(left), root(right)) };
    }

    private foldTrace(query: Uint8Array, sum: Uint8Array, siblings: Uint8Array[]): Uint8Array {
        for (let level = siblings.length - 1; level >= 0; level--) {
            sum = this.fold(query, sum, siblings[level], level);
        }
        return sum;
    }
}

function fixtureHash(label: string, index: number): Uint8Array {
    const data = Buffer.alloc(label.length + 8);
    data.write(label);
    data.writeBigUInt64BE(BigInt(index), label.length);
    return sha3_256(data);
}

function fixture(size: number): Entry[] {
    return Array.from({ length: size }, (_, i) => ({
        path: fixtureHash("zeno-smt-rfc/path/", i),
        value: fixtureHash("zeno-smt-rfc/value/", i),
    })).sort((a, b) => Buffer.compare(a.path, b.path));
}

function traceTerminal(node: TreeNode | null | undefined, path: Uint8Array): Trace {
    const siblings: Uint8Array[] = [];
    while (node && !node.leaf) {
        if (pathBit(path, siblings.length) === 0) {
            siblings.push(root(node.right));
            node = node.left;
        } else {
            siblings.push(root(node.left));
            node = node.right;
        }
    }
    assert(node?.leaf);
    return { leaf: node.leaf, siblings };
}

function traceMember(node: TreeNode | null | undefined, path: Uint8Array): Trace {
    const trace = traceTerminal(node, path);
    assert.equal(Buffer.compare(trace.leaf.path, path), 0);
    return trace;
}

function readBatch(node: TreeNode | null, entries: Entry[]): Trace[] {
    const traces: Trace[] = [];
    for (let input = 0; input < 64; input++) {
        const reads = input < 34 ? 15 : 14;
        for (let j = 0; j < reads; j++) {
            const index = (traces.length * 1973 + 61) % entries.length;
            traces.push(traceMember(node, entries[index].path));
        }
    }
    return traces;
}

type NeighborTrace = { query: Uint8Array; path: Uint8Array; payload: Uint8Array; siblings: Uint8Array[] };

function neighborBatch(model: TreeHash, tree: TreeNode | null, members: Trace[]): NeighborTrace[] {
    return members.map(({ leaf }) => {
        const query = leaf.path.slice();
        query[31] ^= 1;
        const neighbor = traceTerminal(tree, query);
        assert.equal(Buffer.compare(neighbor.leaf.path, leaf.path), 0);
        assert.notEqual(Buffer.compare(neighbor.leaf.path, query), 0);
        const payload = model.profile === "prehashed" ? model.valueHash(neighbor.leaf.value) : neighbor.leaf.value;
        return { query, path: neighbor.leaf.path, payload, siblings: neighbor.siblings };
    });
}

function proofBranchBytes(siblings: Uint8Array[]): number {
    return 7 + Math.ceil(siblings.length / 8) + 32 * siblings.filter((sibling) => sibling !== zero).length;
}

// These tags identify benchmark records. The RFC leaves release IDs open.
const mixedProofTag = { compressed: "R3R1", prehashed: "R3H1" } as const;
type CompressedProfile = keyof typeof mixedProofTag;

function encodeMixedOpening(profile: CompressedProfile, siblings: Uint8Array[],
    payload: Uint8Array, neighborPath?: Uint8Array): Buffer {
    const header = Buffer.alloc(7);
    header.write(mixedProofTag[profile], 0, "ascii");
    header.writeUInt16BE(siblings.length, 4);
    header[6] = neighborPath === undefined ? 1 : 2;
    const bitmap = Buffer.alloc(Math.ceil(siblings.length / 8));
    const stored: Uint8Array[] = [];
    for (const [level, sibling] of siblings.entries()) {
        if (sibling === zero) continue;
        bitmap[level >> 3] |= 0x80 >> (level & 7);
        stored.push(sibling);
    }
    const fields: Uint8Array[] = [header, bitmap, ...stored];
    if (neighborPath !== undefined) fields.push(neighborPath);
    if (neighborPath === undefined || profile === "compressed") {
        const length = Buffer.alloc(2);
        length.writeUInt16BE(payload.length);
        fields.push(length);
    } else {
        assert.equal(payload.length, 32);
    }
    fields.push(payload);
    return Buffer.concat(fields);
}

function replayMixedOpening(model: TreeHash, query: Uint8Array, proof: Buffer): Uint8Array {
    assert(model.profile !== "full");
    assert.equal(proof.toString("ascii", 0, 4), mixedProofTag[model.profile]);
    const depth = proof.readUInt16BE(4);
    assert(depth <= depthLimit);
    const member = proof[6] === 1;
    assert(member || proof[6] === 2);
    const bitmapEnd = 7 + Math.ceil(depth / 8);
    assert(proof.length >= bitmapEnd);
    if (depth % 8 !== 0) assert.equal(proof[bitmapEnd - 1] & (0xff >> (depth % 8)), 0);
    let offset = bitmapEnd;
    const siblings = Array.from({ length: depth }, (_, level) => {
        if ((proof[7 + (level >> 3)] & (0x80 >> (level & 7))) === 0) return zero;
        const sibling = proof.subarray(offset, offset + 32);
        offset += 32;
        assert(sibling.length === 32 && Buffer.compare(sibling, zero) !== 0);
        return sibling;
    });
    if (depth > 0) assert.notEqual(siblings[depth - 1], zero);
    const path = member ? query : proof.subarray(offset, offset + 32);
    if (!member) {
        offset += 32;
        assert(path.length === 32 && Buffer.compare(path, query) !== 0);
        for (let level = 0; level < depth; level++) assert.equal(pathBit(path, level), pathBit(query, level));
    }
    const fixedDigest = !member && model.profile === "prehashed";
    const length = fixedDigest ? 32 : proof.readUInt16BE(offset);
    if (!fixedDigest) offset += 2;
    assert.equal(offset + length, proof.length);
    const payload = proof.subarray(offset);
    return member ? model.replay({ leaf: { path, value: payload }, siblings })
        : model.replayNeighbor({ query, path, payload, siblings });
}

type ProofVector = { key: string; present: boolean; value: string | null; serialized: string };
type Vector = {
    expected_root: string;
    expected_inclusion_proof?: ProofVector;
    expected_non_inclusion_proof?: ProofVector;
};
type SDKHash = { getBytes: () => Uint8Array };
type SDK = {
    verifyProofByPath(root: SDKHash, path: SDKHash, value: Uint8Array, proof: Uint8Array): boolean;
    verifyAbsenceByPath(root: SDKHash, path: SDKHash, proof: Uint8Array): boolean;
};

function encodeV1Opening(path: Uint8Array, leafHash: Uint8Array,
    siblingByDepth: ReadonlyMap<number, Uint8Array>, value: Uint8Array | null): Uint8Array {
    const bitmap = Buffer.alloc(32);
    const stored: Uint8Array[] = [];
    for (let depth = depthLimit - 1; depth >= 0; depth--) {
        const sibling = siblingByDepth.get(depth) ?? zero;
        if (sibling === zero) continue;
        const bit = depthLimit - 1 - depth;
        bitmap[bit >>> 3] |= 0x80 >>> (bit & 7);
        stored.push(sibling);
    }
    const count = Buffer.alloc(2);
    count.writeUInt16BE(stored.length);
    const fields = [Buffer.of(value === null ? 0 : 1), path, leafHash, bitmap, count, ...stored];
    if (value !== null) {
        const length = Buffer.alloc(4);
        length.writeUInt32BE(value.length);
        fields.push(length, value);
    }
    return Buffer.concat(fields);
}

function measureV1MixedOpenings(entries: Entry[], sdk: SDK) {
    const model = new TreeHash("full");
    const tree = model.build(entries);
    const treeRoot = root(tree);
    const expectedRoot = { getBytes: () => treeRoot };
    const memberCounts = newCounts();
    const absenceCounts = newCounts();
    const memberReplay = new TreeHash("full", memberCounts);
    const absenceReplay = new TreeHash("full", absenceCounts);
    const members = readBatch(tree, entries);
    const memberDigest = createHash("sha256");
    const absenceDigest = createHash("sha256");
    const encodedMembers: { path: SDKHash; value: Uint8Array; proof: Uint8Array }[] = [];
    const encodedAbsences: { path: SDKHash; proof: Uint8Array }[] = [];
    let memberBytes = 0, absenceBytes = 0;

    for (const trace of members) {
        const { leaf, siblings } = trace;
        const leafHash = model.leaf(leaf);
        const siblingByDepth = new Map(siblings.entries());
        const memberProof = encodeV1Opening(leaf.path, leafHash, siblingByDepth, leaf.value);
        assert.deepEqual(memberReplay.replay(trace), treeRoot);
        const memberPath = { getBytes: () => leaf.path };
        assert(sdk.verifyProofByPath(expectedRoot, memberPath, leaf.value, memberProof));
        if (measureWire) encodedMembers.push({ path: memberPath, value: leaf.value, proof: memberProof });
        memberBytes += memberProof.length;
        memberDigest.update(memberProof);

        const query = leaf.path.slice();
        query[31] ^= 1;
        assert.equal(traceTerminal(tree, query).leaf, leaf);
        assert(siblings.length < depthLimit);

        siblingByDepth.set(depthLimit - 1, leafHash);
        const absenceProof = encodeV1Opening(query, zero, siblingByDepth, null);
        let sum = zero;
        for (let depth = depthLimit - 1; depth >= 0; depth--) {
            sum = absenceReplay.fold(query, sum, siblingByDepth.get(depth) ?? zero, depth);
        }
        assert.deepEqual(sum, treeRoot);
        const absencePath = { getBytes: () => query };
        assert(sdk.verifyAbsenceByPath(expectedRoot, absencePath, absenceProof));
        if (measureWire) encodedAbsences.push({ path: absencePath, proof: absenceProof });
        absenceBytes += absenceProof.length;
        absenceDigest.update(absenceProof);
    }
    assert.equal(members.length, 930);
    console.log("SMT_MIXED_V1_MEMBERSHIP " + JSON.stringify({
        profile: "full", root: hex(treeRoot), openings: members.length, proof_bytes: memberBytes,
        proof_sha256: memberDigest.digest("hex"), fold: memberCounts,
    }));
    console.log("SMT_MIXED_V1_ABSENCE " + JSON.stringify({
        profile: "full", root: hex(treeRoot), openings: members.length, proof_bytes: absenceBytes,
        proof_sha256: absenceDigest.digest("hex"), fold: absenceCounts,
    }));
    if (measureWire) {
        addWireWorkload("full", entries.length, "wireMember930", encodedMembers, treeRoot,
            ({ path, value, proof }) => sdk.verifyProofByPath(expectedRoot, path, value, proof));
        addWireWorkload("full", entries.length, "wireNeighbor930", encodedAbsences, treeRoot,
            ({ path, proof }) => sdk.verifyAbsenceByPath(expectedRoot, path, proof));
    }
}

async function validatePinnedSDK() {
    const sdk = await import(pathToFileURL(verifierFile).href) as SDK;
    const data = readFileSync(resolve(sdkDir, "test/fixtures/smt-v1-test-vectors.json"), "utf8");
    const { vectors } = JSON.parse(data) as { vectors: Vector[] };
    const sdkHash = (value: string) => ({ getBytes: () => bytes(value) });
    let checked = 0;
    for (const vector of vectors) {
        for (const proof of [vector.expected_inclusion_proof, vector.expected_non_inclusion_proof]) {
            if (!proof) continue;
            const expected = sdkHash(vector.expected_root);
            const path = sdkHash(proof.key);
            const serialized = bytes(proof.serialized);
            const result = proof.present
                ? sdk.verifyProofByPath(expected, path, bytes(proof.value ?? ""), serialized)
                : sdk.verifyAbsenceByPath(expected, path, serialized);
            assert(result);
            checked++;
        }
    }
    assert(checked > 0);
    console.log("SDK_V1_VALID_PROOFS", checked);
    return sdk;
}

type Operation = { label: string; profile: Profile; size: number; run: () => Uint8Array };
const operations: Operation[] = [];
const wireOperations: Operation[] = [];

function addWireWorkload<T>(profile: Profile, size: number, label: string, proofs: readonly T[],
    expectedRoot: Uint8Array, verify: (proof: T) => boolean): void {
    assert.equal(proofs.length, 930);
    wireOperations.push({ profile, size, label, run: () => {
        for (const proof of proofs) assert(verify(proof));
        return expectedRoot;
    } });
}

for (const size of [1024, 4096]) {
    const entries = fixture(size);
    for (const profile of profiles) {
        const build = newCounts();
        const fold = newCounts();
        const model = new TreeHash(profile);
        const measuredBuild = new TreeHash(profile, build);
        const measuredFold = new TreeHash(profile, fold);
        const tree = measuredBuild.build(entries);
        const traces = readBatch(tree, entries);
        const depths = traces.map((trace) => trace.siblings.length);
        for (const trace of traces) {
            assert.deepEqual(measuredFold.replay(trace), root(tree));
        }
        console.log("SMT_DATA " + JSON.stringify({
            size, profile, root: hex(root(tree)), build, fold, witnesses: traces.length,
            depth_sum: depths.reduce((a, b) => a + b, 0), depth_max: Math.max(...depths),
        }));
        operations.push({ label: "build", profile, size, run: () => root(model.build(entries)) });
        if (size === 4096) {
            operations.push({
                label: "fold930", profile, size,
                run: () => {
                    let last = zero;
                    for (const trace of traces) last = model.replay(trace);
                    return last;
                },
            });
        }
    }
}

const mixed = fixture(4096);
for (let i = 0; i < mixed.length; i += 8) {
    mixed[i].value = Buffer.alloc(16384, Buffer.from(mixed[i].value));
}
for (const profile of ["compressed", "prehashed"] as const) {
    const model = new TreeHash(profile);
    const tree = model.build(mixed);
    const members = readBatch(tree, mixed);
    const neighbors = neighborBatch(model, tree, members);
    const member = newCounts();
    const neighbor = newCounts();
    const memberFold = new TreeHash(profile, member);
    const neighborFold = new TreeHash(profile, neighbor);
    const memberStream = createHash("sha256");
    const neighborStream = createHash("sha256");
    const encodedMembers: { query: Uint8Array; proof: Buffer }[] = [];
    const encodedNeighbors: typeof encodedMembers = [];
    let memberBytes = 0, neighborBytes = 0, largeValues = 0;
    for (const [index, trace] of members.entries()) {
        const absent = neighbors[index];
        const memberProof = encodeMixedOpening(profile, trace.siblings, trace.leaf.value);
        const neighborProof = encodeMixedOpening(profile, absent.siblings, absent.payload, absent.path);
        assert.deepEqual(replayMixedOpening(memberFold, trace.leaf.path, memberProof), root(tree));
        assert.deepEqual(replayMixedOpening(neighborFold, absent.query, neighborProof), root(tree));
        if (measureWire) {
            encodedMembers.push({ query: trace.leaf.path, proof: memberProof });
            encodedNeighbors.push({ query: absent.query, proof: neighborProof });
        }
        if (trace.leaf.value.length === 16384) largeValues++;
        assert.equal(memberProof.length, proofBranchBytes(trace.siblings) + 2 + trace.leaf.value.length);
        const neighborLength = proofBranchBytes(absent.siblings) + 32 + absent.payload.length;
        assert.equal(neighborProof.length, neighborLength + (profile === "compressed" ? 2 : 0));
        memberBytes += memberProof.length;
        neighborBytes += neighborProof.length;
        memberStream.update(memberProof);
        neighborStream.update(neighborProof);
    }
    assert.equal(members.length, 930);
    assert.equal(largeValues, 116);
    console.log("SMT_MIXED " + JSON.stringify({
        profile, root: hex(root(tree)), size: mixed.length, openings: members.length, large_values: largeValues,
        member_bytes: memberBytes, neighbor_bytes: neighborBytes, member, neighbor,
    }));
    console.log("SMT_MIXED_ENCODED " + JSON.stringify({
        profile, root: hex(root(tree)), openings: members.length,
        member_bytes: memberBytes, member_sha256: memberStream.digest("hex"),
        neighbor_bytes: neighborBytes, neighbor_sha256: neighborStream.digest("hex"),
    }));
    if (measureWire) {
        const expectedRoot = root(tree);
        const verify = ({ query, proof }: (typeof encodedMembers)[number]) =>
            Buffer.compare(replayMixedOpening(model, query, proof), expectedRoot) === 0;
        addWireWorkload(profile, mixed.length, "wireMember930", encodedMembers, expectedRoot, verify);
        addWireWorkload(profile, mixed.length, "wireNeighbor930", encodedNeighbors, expectedRoot, verify);
    }
    operations.push({ label: "mixedMember930", size: mixed.length, profile, run: () => {
        let last = zero;
        for (const trace of members) last = model.replay(trace);
        return last;
    } });
    operations.push({ label: "mixedNeighbor930", size: mixed.length, profile, run: () => {
        let last = zero;
        for (const trace of neighbors) last = model.replayNeighbor(trace);
        return last;
    } });
}

function checkPrehashedCheckpointReplay() {
    const model = new TreeHash("prehashed");
    const projected = fixture(4096);
    let values = new Map(projected.map((e) => [hex(e.path), e]));
    let current: TreeNode | null = null;
    for (const { path, value } of projected.slice().reverse()) {
        current = model.updatePrehashed(current, path, value);
    }
    function check(name: string) {
        const rows = [...values.values()].sort((a, b) => Buffer.compare(a.path, b.path));
        const actual = root(current);
        assert.deepEqual(actual, root(model.build(rows)), name);
        console.log("SMT_REPLAY " + JSON.stringify({ case: name, entries: values.size, root: hex(actual) }));
    }
    function apply(name: string, path: Uint8Array, value: Uint8Array | null) {
        current = model.updatePrehashed(current, path, value);
        if (value === null) values.delete(hex(path));
        else values.set(hex(path), { path, value });
        check(name);
    }

    check("reverse-insert-checkpoint");
    const checkpoint = current;
    const snapshot = new Map(values);
    const path = projected[61].path;
    const neighbor = path.slice();
    neighbor[31] ^= 1;
    assert(!values.has(hex(neighbor)));
    apply("overwrite-16-kib", path, Buffer.alloc(16384, 0x7a));
    apply("split-at-bit-255", neighbor, Uint8Array.of(0x31));
    assert.equal(traceMember(current, neighbor).siblings.length, depthLimit);
    apply("lift-surviving-singleton", neighbor, null);
    assert.equal(traceMember(current, path).siblings.length, traceMember(checkpoint, path).siblings.length);
    apply("delete-member", path, null);
    const prior = current;
    apply("absent-delete", path, null);
    assert.equal(prior, current);

    current = checkpoint;
    values = new Map(snapshot);
    check("restore-checkpoint");
    assert.deepEqual(model.replay(traceMember(checkpoint, path)), root(checkpoint));
    apply("alternate-present-empty", path, new Uint8Array(0));
    apply("alternate-neighbor", neighbor, Uint8Array.of(0x42));
    apply("alternate-delete-member", path, null);
}

function checkPrehashedNodeProjection() {
    // Match the account-store rows in cmd/audit-state-root at 1629cf0b.
    const legacy = "39d990ce6c650ee62de3d576306ee49c594d9f67eb3485ddf9984192ee513ab1";
    const raw = "b871b92ca72f686194418117dad756d2522f8339bd9010e9bfc89135cae39930";
    const entries: Entry[] = [];
    const model = new TreeHash("prehashed");
    let incremental: TreeNode | null = null;
    let valueBytes = 0;
    for (let i = 127; i >= 0; i--) {
        const key = Buffer.alloc(30);
        key[0] = 3;
        key[21] = 3 + i % 2;
        key.writeBigUInt64BE(BigInt(i), 22);
        const value = Buffer.alloc(i % 2 === 0 ? 8 : 64);
        for (let offset = 0; offset < value.length; offset += 8) {
            value.writeBigUInt64BE(BigInt(i + 1), offset);
        }
        const path = sha3_256(key);
        entries.push({ path, value });
        valueBytes += value.length;
        incremental = model.updatePrehashed(incremental, path, value);
    }
    entries.sort((a, b) => Buffer.compare(a.path, b.path));
    for (const profile of profiles) {
        const build = newCounts();
        const tree = new TreeHash(profile, build).build(entries);
        const sum = hex(root(tree));
        if (profile === "full") {
            assert.equal(sum, legacy);
            assert.equal(build.permutations, 32032);
        } else if (profile === "compressed") {
            assert.equal(sum, raw);
            assert.equal(build.permutations, 301);
        } else {
            assert.deepEqual(root(tree), root(incremental));
            assert.equal(build.value_hashes, entries.length);
        }
        const replay = new TreeHash(profile);
        for (const entry of entries) {
            assert.deepEqual(replay.replay(traceMember(tree, entry.path)), root(tree));
        }
        console.log("SMT_NODE_PROJECTION " + JSON.stringify({
            profile, root: sum, entries: entries.length, value_bytes: valueBytes, membership_checks: entries.length, build,
        }));
    }
}

checkPrehashedCheckpointReplay();
checkPrehashedNodeProjection();
measureV1MixedOpenings(mixed, await validatePinnedSDK());

const emptyValue = { path: zero, value: new Uint8Array(0) };
const lastBit = new Uint8Array(32);
lastBit[31] = 1;
for (const profile of profiles) {
    const model = new TreeHash(profile);
    const deep = model.build([emptyValue, { path: lastBit, value: Uint8Array.of(1) }]);
    assert.deepEqual(model.replay(traceMember(deep, zero)), root(deep));
    assert.notDeepEqual(root(model.build([emptyValue])), root(model.build([])));
}

const noble = JSON.parse(readFileSync(resolve(sdkDir, "node_modules/@noble/hashes/package.json"), "utf8")) as { version: string };
console.log("RUNTIME " + JSON.stringify({ node: process.version, platform: process.platform, architecture: process.arch, noble: noble.version }));
if (mode !== "--correctness-only") {
    const selectedOperations = measureWire ? wireOperations : operations;
    let sink = zero;
    for (const operation of selectedOperations) sink = operation.run();

    for (let sample = 1; sample <= 5; sample++) {
        const order = sample % 2 === 1 ? selectedOperations : [...selectedOperations].reverse();
        for (const operation of order) {
            let iterations = 0;
            const start = performance.now();
            let elapsed: number;
            do {
                sink = operation.run();
                iterations++;
                elapsed = performance.now() - start;
            } while (elapsed < 180 && iterations < 1024);
            console.log("TIMING_DATA " + JSON.stringify({
                sample, profile: operation.profile, size: operation.size, workload: operation.label,
                iterations, ns_per_op: Math.round(elapsed * 1e6 / iterations),
            }));
        }
    }
    console.log("CHECKSUM " + hex(sink));
}
