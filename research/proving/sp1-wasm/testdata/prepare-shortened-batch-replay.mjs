import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { bindRegisteredValidityBatch } from "../../sp1-plonk/statement.mts";

const guestElfSha256 = "9391cba7cb5d0778c6997bfc0160f96869a8b76b58afb55677321de75d1bc6bc";
const registryId = "b1a07fecfb131d38e9179b2141199197217074975aba34d1a822c3a9352085f0";
const epoch = 4n;
const checkpointRanges = [
    { name: "shortened-head", start: "0", end: "3", batchId: "0" },
    { name: "shortened-tail", start: "3", end: "4", batchId: "1" },
    { name: "byte-bounded-head", start: "0", end: "2", batchId: "0", maxWitnessBytes: 6_660 },
];

function artifactPins(files) {
    return Object.fromEntries(Array.from(files, ([name, bytes]) => [
        name, { bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") },
    ]));
}

function packageReplay(entries, setup, scope) {
    const files = new Map();
    for (const { range, prepared, publicValues, policy } of entries) {
        const bound = bindRegisteredValidityBatch(prepared, publicValues, policy, guestElfSha256, setup);
        files.set(`${range.name}.witness`, bound.witness);
        files.set(`${range.name}.public`, bound.publicValues);
        files.set(`${range.name}.digest`, bound.publicValuesDigest);
    }
    const manifest = {
        scope,
        guestElfSha256,
        programVKey: setup.programVKey,
        registryId,
        ranges: entries.map(({ range }) => range),
        artifacts: artifactPins(files),
    };
    return { manifest, files };
}

/** Package one pinned replay range after the SDK has verified its synthetic checkpoint. */
export async function prepareCheckpointFixtureReplay(selection, setup) {
    const { checkpoint, policy } = selection;
    const { start, end, nextBatchId } = checkpoint.prefix;
    const range = checkpointRanges.find((entry) =>
        start.ordinal === BigInt(entry.start) && end.ordinal === BigInt(entry.end) && nextBatchId === BigInt(entry.batchId));
    assert(range, "Expected a pinned shortened checkpoint fixture range");
    assert(policy.registryId === registryId && policy.epoch === epoch, "Expected the pinned checkpoint fixture policy");
    const { reconstructShortenedFixtureBatchAtCheckpoint } = await import("./reconstruct-shortened-batch-claims.mjs");
    const { maxWitnessBytes, ...manifestRange } = range;
    const replay = reconstructShortenedFixtureBatchAtCheckpoint(checkpoint, maxWitnessBytes);
    return packageReplay([{ range: manifestRange, ...replay, policy }], setup, "SYNTHETIC_CHECKPOINT_POLICY");
}

export function readRegistryPayload(keyPath) {
    const keyBytes = 34_368;
    const keyFile = openSync(keyPath, constants.O_RDONLY | constants.O_NOFOLLOW);
    const key = Buffer.alloc(keyBytes + 1);
    try {
        const info = fstatSync(keyFile);
        assert(info.isFile() && info.size === keyBytes, "Expected the 34,368-byte release key");
        let received = 0;
        while (received < key.length) {
            const count = readSync(keyFile, key, received, key.length - received, null);
            if (count === 0) break;
            received += count;
        }
        assert.equal(received, keyBytes, "Release key size changed during read");
    } finally {
        closeSync(keyFile);
    }
    const root = Buffer.from("002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352", "hex");
    return Buffer.concat([Buffer.of(1), root, key.subarray(0, keyBytes)]);
}

async function main() {
    const [client, sdk, gasTable, ...selection] = process.argv.slice(2);
    assert(client && sdk && gasTable, "Supply the pinned client, SDK and gas table");
    if (selection[0] === "--checkpoint-head-draft" || selection[0] === "--checkpoint-bounded-head-draft") {
        const [mode, output, seedFlag, ...paths] = selection;
        assert(output === "stream" && seedFlag === "--seed-files" && paths.length === 3,
            "Supply stream and three ordered seed files for the checkpoint head draft");
        const { reconstructCheckpointHeadDraft } = await import("./reconstruct-shortened-batch-claims.mjs");
        const bounded = mode === "--checkpoint-bounded-head-draft";
        const { prepared, publicValues } = reconstructCheckpointHeadDraft(bounded ? 6_660 : undefined);
        assert.equal(prepared.start, 0n);
        assert.equal(prepared.end, bounded ? 2n : 3n);
        assert.equal(prepared.batchId, 0n);
        process.stdout.write(prepared.witness);
        process.stdout.write(publicValues);
        return;
    }
    if (selection[0] === "--tail-draft" || selection[0] === "--checkpoint-tail-draft") {
        const [mode, draftArtifact, seedOption, ...seedPaths] = selection;
        assert(["manifest", "witness", "public", "stream"].includes(draftArtifact),
            "Choose manifest, witness, public or stream for the requested tail draft");
        assert(seedOption === undefined || (seedOption === "--seed-files" && seedPaths.length === 3),
            "Supply three ordered paths with --seed-files, or supply the complete seed stream on stdin");
        const { shortenedFixtureBatches, reconstructShortenedFixtureBatchAtCheckpoint } =
            await import("./reconstruct-shortened-batch-claims.mjs");
        const [head, tail] = shortenedFixtureBatches;
        const useCheckpoint = mode === "--checkpoint-tail-draft";
        // Rebuild receipts with the batch ID assigned by the synthetic Settlement checkpoint.
        const { prepared, publicValues } = useCheckpoint ? reconstructShortenedFixtureBatchAtCheckpoint({
            chainIdentifier: tail.publicValues.readBigUInt64BE(25),
            genesisHash: tail.publicValues.subarray(33, 65),
            domainId: tail.publicValues.readUInt32BE(65),
            preStateRoot: head.prepared.postStateRoot,
            prefix: {
                nextBatchId: 1n,
                start: {
                    ordinal: head.prepared.end,
                    hash: { getBytes: () => head.prepared.endPrefixHash },
                    lastGlobalIndex: head.prepared.lastInputSeq,
                },
                end: { ordinal: tail.prepared.end, hash: { getBytes: () => tail.prepared.endPrefixHash } },
            },
        }) : tail;
        assert.equal(prepared.batchId, useCheckpoint ? 1n : 13n, "Unexpected shortened-tail batch ID");
        if (draftArtifact === "manifest") {
            const draftFiles = new Map([["shortened-tail.draft.witness", prepared.witness],
                ["shortened-tail.draft.public", publicValues]]);
            process.stdout.write(JSON.stringify({
                scope: "UNBOUND_SYNTHETIC_TAIL_FIXTURE", guestElfSha256,
                range: { name: "shortened-tail", start: prepared.start.toString(), end: prepared.end.toString(),
                    batchId: prepared.batchId.toString() },
                artifacts: artifactPins(draftFiles),
            }) + "\n");
        } else if (draftArtifact === "stream") {
            process.stdout.write(prepared.witness);
            process.stdout.write(publicValues);
        } else {
            process.stdout.write(draftArtifact === "witness" ? prepared.witness : publicValues);
        }
        return;
    }
    const [setupJson, keyPath, artifact] = selection;
    assert(setupJson && keyPath && artifact, "Supply the verified setup JSON, wrap key and output name");
    const setup = JSON.parse(setupJson);
    assert.equal(setup?.elfSha256, guestElfSha256, "Setup ELF differs from the version 2 replay ELF");
    const registryPayload = readRegistryPayload(keyPath);
    const { shortenedFixtureBatches } = await import("./reconstruct-shortened-batch-claims.mjs");
    const entries = shortenedFixtureBatches.map(({ prepared, publicValues }, index) => ({
        range: { name: checkpointRanges[index].name, start: prepared.start.toString(), end: prepared.end.toString() },
        prepared, publicValues,
        policy: {
            chainIdentifier: publicValues.readBigUInt64BE(25),
            genesisHash: publicValues.toString("hex", 33, 65),
            domainId: publicValues.readUInt32BE(65),
            stfProgramVKey: setup.programVKey,
            registryId,
            registryPayload,
            epoch,
            maxBatchGas: 50_000_000n,
        },
    }));
    const { manifest, files } = packageReplay(entries, setup, "SYNTHETIC_FIXTURE_POLICY");
    if (artifact === "manifest") {
        process.stdout.write(JSON.stringify(manifest) + "\n");
    } else {
        assert(files.has(artifact), "Unknown replay artifact");
        process.stdout.write(files.get(artifact));
    }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
    await main();
}
