import assert from "node:assert/strict";
import { Readable, Writable } from "node:stream";
import test from "node:test";

import { releaseArchive, verifyArchiveFile, verifyArchiveHeaders, verifyArchiveStream } from "./circuit-archive.mjs";

const payload = Buffer.from("123456789");
const checksum = Buffer.from("ae8b14860a799888", "hex").toString("base64");
const digest = "15e2b0d3c33891ebb0f1ef609ec419420c20e320ce94c65fbc8c3312448eb225";

test("streams the CRC-64/NVME check vector across uneven chunks", async () => {
    const chunks = [payload.subarray(0, 1), payload.subarray(1, 6), payload.subarray(6)];
    const copied = [];
    const output = new Writable({
        write(chunk, _encoding, done) {
            copied.push(chunk);
            done();
        },
    });
    const receipt = await verifyArchiveStream(Readable.from(chunks), output, {
        bytes: payload.length,
        crc64nvme: checksum,
    });
    assert.deepEqual(Buffer.concat(copied), payload);
    assert.deepEqual(receipt, { bytes: payload.length, crc64nvme: checksum, sha256: digest });
});

test("reports a failed transport if the payload is incomplete or changed", async () => {
    const expected = { bytes: payload.length, crc64nvme: checksum };
    for (const example of [
        { input: payload.subarray(0, -1), message: /length or full-object checksum/ },
        { input: Buffer.from("123456788"), message: /length or full-object checksum/ },
        { input: Buffer.concat([payload, payload]), message: /exceeded its pinned byte count/ },
    ]) {
        const output = new Writable({ write(_chunk, _encoding, done) { done(); } });
        await assert.rejects(verifyArchiveStream(Readable.from([example.input]), output, expected), example.message);
    }
});

test("checks a retained regular file by content without forwarding its bytes", async () => {
    const file = new URL("./circuit-release.json", import.meta.url);
    const expected = { bytes: 280, crc64nvme: "GoZ7VvS7c5A=" };
    assert.deepEqual(await verifyArchiveFile(file, expected), {
        ...expected, sha256: "e720143d75aaffdad07463f79c00b97c49ffa3fdc7449c133620e45b9c2dbf7e",
    });
    await assert.rejects(verifyArchiveFile(file, { ...expected, bytes: 281 }), /pinned byte count/);
    await assert.rejects(verifyArchiveFile(file, { ...expected, crc64nvme: checksum }), /full-object checksum/);
    await assert.rejects(verifyArchiveFile(new URL("./", import.meta.url), expected), /regular, single-link/);
});

test("requires the full-object checksum and pinned HTTP metadata", () => {
    const headers = {
        "content-length": String(releaseArchive.bytes),
        etag: releaseArchive.eTag,
        "x-amz-checksum-type": "FULL_OBJECT",
        "x-amz-checksum-crc64nvme": releaseArchive.crc64nvme,
    };
    assert.doesNotThrow(() => verifyArchiveHeaders(200, headers));
    assert.throws(() => verifyArchiveHeaders(206, headers), /differs from the pinned release/);
    assert.throws(() => verifyArchiveHeaders(200, { ...headers, "x-amz-checksum-type": "COMPOSITE" }),
        /differs from the pinned release/);
});
