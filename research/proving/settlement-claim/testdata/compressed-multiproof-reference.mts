import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { hrtime, stdin } from "node:process";
import { fullDepthFrontier, verifyFullDepthFrontier } from "./full-depth-frontier-reference.mts";
import { generatePhase3Packet } from "./phase3-compressed-fixture.mts";
import {
    verifyCompressedMultiProof,
    verifyValueCommittedMultiProof,
    type CompressedProofResult,
} from "../compressed-multiproof.mts";

type Query = { path: string; present: boolean; value: string };
type Fixture = {
    name: "empty" | "mixed" | "last-bit" | "phase3";
    profile: "ZMP1" | "ZMV1";
    count: number;
    root: string;
    wire: string;
    queries?: Query[];
};

const profileRoots = {
    ZMP1: "37f431d6b4d9606b9dae334a4778dc03e4a9283f1caf6673f994940d10709cd8",
    ZMV1: "1077de4c243e62d4178702e76bea5ac57c0437544bd8dea9b3b87f32f784c8dc",
};
const fullDepthRoot = "a83327f8bb885f0ce57a5fcc4e94733a88e5a8727423c6a1c1a8c881e8bf87c3";

function fromHex(data: string): Buffer {
    assert.match(data, /^(?:[a-f0-9]{2})*$/);
    return Buffer.from(data, "hex");
}

function phase3Leaves(): Query[] {
    return Array.from({ length: 4096 }, (_, i) => {
        const index = Buffer.alloc(8);
        index.writeBigUInt64BE(BigInt(i));
        return {
            path: createHash("sha3-256").update("zeno-smt-rfc/path/").update(index).digest("hex"),
            value: createHash("sha3-256").update("zeno-smt-rfc/value/").update(index).digest("hex"),
            present: true,
        };
    }).sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
}

async function readGoLog(): Promise<Buffer> {
    const parts: Buffer[] = [];
    let length = 0;
    for await (const chunk of stdin) {
        assert(Buffer.isBuffer(chunk));
        length += chunk.length;
        assert(length <= 1 << 20, "Go multiproof log exceeds the input limit");
        parts.push(chunk);
    }
    return Buffer.concat(parts, length);
}

function goFixtures(log: Buffer): Fixture[] {
    const prefix = "R3_COMPRESSED_MULTIPROOF_VECTOR ";
    const fixtures: Fixture[] = [];
    for (const line of log.toString("utf8").split("\n")) {
        const start = line.indexOf(prefix);
        if (start !== -1) fixtures.push(JSON.parse(line.slice(start + prefix.length)) as Fixture);
    }
    return fixtures;
}

function guestPublicValues(
    root: Buffer, paths: readonly Buffer[], magic: string, results: readonly CompressedProofResult[],
): string {
    const count = Buffer.alloc(2);
    count.writeUInt16BE(paths.length);
    const digest = createHash("sha256")
        .update("zeno:r3-compressed-multiproof:v1\0", "ascii")
        .update(magic, "ascii").update(root).update(count);
    const length = Buffer.alloc(2);
    for (const [i, result] of results.entries()) {
        digest.update(paths[i]).update(Buffer.of(result.present ? 1 : 0));
        if (result.present) {
            length.writeUInt16BE(result.value.length);
            digest.update(length).update(result.value);
        }
    }
    return digest.digest("hex");
}

type HostCase = {
    id: string;
    input: Buffer;
    publicValuesHex: string;
    verify: () => string;
};

function timeHostCases(cases: readonly HostCase[]) {
    const samplesPerCase = 5;
    const minSampleNs = 180_000_000n;
    const samples = [];
    for (const fixture of cases) assert.equal(fixture.verify(), fixture.publicValuesHex, fixture.id);
    for (let sample = 0; sample < samplesPerCase; sample++) {
        for (let offset = 0; offset < cases.length; offset++) {
            const fixture = cases[(sample + offset) % cases.length];
            const start = hrtime.bigint();
            let iterations = 0;
            let elapsed: bigint;
            do {
                assert.equal(fixture.verify(), fixture.publicValuesHex, fixture.id);
                iterations++;
                elapsed = hrtime.bigint() - start;
            } while (elapsed < minSampleNs);
            samples.push({ id: fixture.id, sample: sample + 1, iterations, elapsedNs: Number(elapsed) });
        }
    }
    return { samplesPerCase, minSampleNs: Number(minSampleNs), samples };
}

const args = process.argv.slice(2);
const [mode, requestedCase] = args;
assert(args.length === 0 || (args.length === 1 && (
    mode === "--guest-manifest" || mode === "--v1-manifest" || mode === "--v1-input" ||
    mode === "--host-benchmark" || mode === "--synthetic-host-benchmark" || mode === "--synthetic-manifest"
)) ||
    (args.length === 2 && (mode === "--guest-input" || mode === "--synthetic-input")),
"Usage: compressed-multiproof-reference.mts [--guest-manifest | --guest-input PROFILE/CASE | --v1-manifest | --v1-input | --host-benchmark | --synthetic-host-benchmark | --synthetic-manifest | --synthetic-input PROFILE/phase3]");

const syntheticManifest = mode === "--synthetic-manifest";
const synthetic = mode === "--synthetic-host-benchmark" || mode === "--synthetic-input" || syntheticManifest;
const hostBenchmark = mode === "--synthetic-host-benchmark" || mode === "--host-benchmark";
const v1Input = mode === "--v1-input" || (mode === "--synthetic-input" && requestedCase === "V1/phase3");
const fixtures = new Set<string>();
const caseCounts = { empty: 4, mixed: 4, "last-bit": 3, phase3: 930 };
const leaves = phase3Leaves();
const spread = Array.from({ length: caseCounts.phase3 }, (_, i) => Math.floor(i * leaves.length / caseCounts.phase3));
const corpus = spread.map((i) => leaves[i]);
const log = synthetic ? Buffer.alloc(0) : await readGoLog();
let vectors: Fixture[];
if (synthetic) {
    const entries = leaves.map(({ path, value }) => ({ path: fromHex(path), value: fromHex(value) }));
    const paths = spread.map((index) => entries[index].path);
    vectors = (["ZMP1", "ZMV1"] as const).map((profile) => {
        const { root, wire } = generatePhase3Packet(profile, entries, paths);
        return { name: "phase3", profile, count: paths.length, root: root.toString("hex"), wire: wire.toString("base64") };
    });
} else {
    vectors = goFixtures(log);
}
const guestManifest = [];
const hostCases: HostCase[] = [];
let selectedInput: Buffer | undefined;
let members = 0;
let absences = 0;
for (const fixture of vectors) {
    const { name, profile, count } = fixture;
    const id = `${profile}/${name}`;
    assert(profile === "ZMP1" || profile === "ZMV1", id);
    assert.equal(count, caseCounts[name], id);
    assert(!fixtures.has(id), id);
    fixtures.add(id);
    const root = fromHex(fixture.root);
    const wire = Buffer.from(fixture.wire, "base64");
    assert.equal(wire.toString("base64"), fixture.wire, id);
    const queries = name === "phase3" ? corpus : fixture.queries;
    assert(queries && queries.length === count, id);
    if (name === "phase3") assert.equal(fixture.root, profileRoots[profile], id);
    const paths = queries.map(query => fromHex(query.path));
    const verify = profile === "ZMP1" ? verifyCompressedMultiProof : verifyValueCommittedMultiProof;
    const other = profile === "ZMP1" ? verifyValueCommittedMultiProof : verifyCompressedMultiProof;
    const got = verify(root, paths, wire);
    assert.deepEqual(got, queries.map(query => query.present
        ? { present: true, value: fromHex(query.value) }
        : { present: false }), id);
    members += got.filter(item => item.present).length;
    absences += got.filter(item => !item.present).length;

    const wrongRoot = Buffer.from(root);
    wrongRoot[0] ^= 1;
    assert.throws(() => verify(wrongRoot, paths, wire), /root mismatch/, id);
    assert.throws(() => verify(root, paths, wire.subarray(0, -1)), /Incomplete/, id);
    assert.throws(() => verify(root, paths, Buffer.concat([wire, Buffer.of(0)])), /Trailing/, id);
    assert.throws(() => verify(root, paths.slice(1), wire), /header/, id);
    assert.throws(() => verify(root, [...paths].reverse(), wire), /strictly increasing/, id);
    assert.throws(() => other(root, paths, wire), /header/, id);

    if (hostBenchmark && name === "phase3") {
        const input = Buffer.concat([root, wire.subarray(4, 6), ...paths, wire]);
        hostCases.push({
            id, input, publicValuesHex: guestPublicValues(root, paths, profile, got),
            verify() {
                const queryCount = input.readUInt16BE(32);
                assert.equal(queryCount, count);
                const pathsEnd = 34 + queryCount * 32;
                const queryPaths = Array.from({ length: queryCount }, (_, i) => input.subarray(34 + i * 32, 66 + i * 32));
                const results = verify(root, queryPaths, input.subarray(pathsEnd));
                return guestPublicValues(root, queryPaths, profile, results);
            },
        });
    }
    if (mode === "--guest-manifest" || syntheticManifest || requestedCase === id) {
        const input = Buffer.concat([root, wire.subarray(4, 6), ...paths, wire]);
        if (mode === "--guest-manifest" || syntheticManifest) {
            guestManifest.push({
                id,
                queries: count,
                inputBytes: input.length,
                inputSha256: createHash("sha256").update(input).digest("hex"),
                publicValuesHex: guestPublicValues(root, paths, profile, got),
            });
        } else {
            selectedInput = input;
        }
    }
}
assert.equal(fixtures.size, synthetic ? 2 : 8);
assert.equal(members, synthetic ? 1860 : 1866);
assert.equal(absences, synthetic ? 0 : 16);
if (mode === "--guest-manifest") {
    console.log(JSON.stringify({
        goLogSha256: createHash("sha256").update(log).digest("hex"),
        cases: guestManifest,
    }));
} else if (mode === "--guest-input" || (mode === "--synthetic-input" && !v1Input)) {
    assert(selectedInput, synthetic ? "Unknown Phase 3 fixture" : "Unknown Go multiproof fixture");
    process.stdout.write(selectedInput);
} else if (mode === "--v1-manifest" || v1Input || hostBenchmark || syntheticManifest) {
    const entries = leaves.map(({ path, value }) => ({ path: fromHex(path), value: fromHex(value) }));
    const root = fromHex(fullDepthRoot);
    const { input, ...work } = fullDepthFrontier(entries, spread, root);
    assert(input.length <= 1 << 20, "Full-depth benchmark input exceeds the output limit");
    if (hostBenchmark) {
        const checked = verifyFullDepthFrontier(input, root);
        const selected = spread.map((i) => entries[i]);
        assert.deepEqual(checked.rows, selected);
        assert.equal(checked.sha3Permutations, work.sha3Permutations);
        const resultDigest = (rows: typeof selected) => guestPublicValues(
            root, rows.map(({ path }) => path), "ZFV1", rows.map(({ value }) => ({ present: true, value })),
        );
        hostCases.unshift({
            id: "V1/phase3", input, publicValuesHex: resultDigest(selected),
            verify: () => resultDigest(verifyFullDepthFrontier(input, root).rows),
        });
        const timing = timeHostCases(hostCases);
        console.log(JSON.stringify({
            runtime: { node: process.version, platform: process.platform, arch: process.arch },
            ...(synthetic ? { fixtureSource: "DETERMINISTIC_PHASE3" }
                : { goLogSha256: createHash("sha256").update(log).digest("hex") }),
            queries: spread.length,
            cases: hostCases.map(({ id, input, publicValuesHex }) => ({
                id, inputBytes: input.length, inputSha256: createHash("sha256").update(input).digest("hex"), publicValuesHex,
            })),
            v1: work,
            ...timing,
        }));
    } else if (v1Input) {
        process.stdout.write(input);
    } else {
        const selected = spread.map((i) => entries[i]);
        const manifest = {
            id: "V1/phase3",
            goLogSha256: createHash("sha256").update(log).digest("hex"),
            root: fullDepthRoot,
            queries: spread.length,
            inputBytes: input.length,
            inputSha256: createHash("sha256").update(input).digest("hex"),
            publicValuesHex: guestPublicValues(
                root, selected.map(({ path }) => path), "ZFV1",
                selected.map(({ value }) => ({ present: true, value })),
            ),
            ...work,
        };
        if (syntheticManifest) {
            for (const { id, inputBytes, inputSha256, publicValuesHex } of [manifest, ...guestManifest]) {
                console.log([id, inputBytes, inputSha256, publicValuesHex].join("\t"));
            }
        } else {
            console.log(JSON.stringify(manifest));
        }
    }
} else {
    console.log("R3_COMPRESSED_MULTIPROOF_TS vectors=%d members=%d absences=%d", fixtures.size, members, absences);
}
