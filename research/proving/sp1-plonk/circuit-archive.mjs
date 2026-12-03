import { createHash } from "node:crypto";
import { constants, open } from "node:fs/promises";
import { request } from "node:https";
import { Transform, Writable } from "node:stream";
import { finished, pipeline } from "node:stream/promises";
import releasePin from "./circuit-release.json" with { type: "json" };

export const releaseArchive = Object.freeze(releasePin);

// Reflected CRC-64/NVME polynomial in two 32-bit words.
const polynomialHigh = 0x9a6c9329;
const polynomialLow = 0xac4bc9b5;
const tableHigh = new Uint32Array(256);
const tableLow = new Uint32Array(256);
for (let byte = 0; byte < tableHigh.length; byte++) {
    let high = 0;
    let low = byte;
    for (let bit = 0; bit < 8; bit++) {
        const nextBit = low & 1;
        low = (low >>> 1) | (high << 31);
        high >>>= 1;
        if (nextBit) {
            high ^= polynomialHigh;
            low ^= polynomialLow;
        }
    }
    tableHigh[byte] = high;
    tableLow[byte] = low;
}

export async function verifyArchiveStream(source, output, expected) {
    const sha256 = createHash("sha256");
    let crcHigh = 0xffffffff;
    let crcLow = 0xffffffff;
    let bytes = 0;
    let receipt;
    const validator = new Transform({
        transform(chunk, _encoding, done) {
            bytes += chunk.length;
            if (bytes > expected.bytes) {
                done(new Error("Circuit archive exceeded its pinned byte count"));
                return;
            }
            sha256.update(chunk);
            for (const byte of chunk) {
                const entry = (crcLow ^ byte) & 0xff;
                crcLow = (crcLow >>> 8) ^ (crcHigh << 24) ^ tableLow[entry];
                crcHigh = (crcHigh >>> 8) ^ tableHigh[entry];
            }
            done(null, chunk);
        },
        flush(done) {
            const crc = Buffer.alloc(8);
            crc.writeUInt32BE((~crcHigh) >>> 0, 0);
            crc.writeUInt32BE((~crcLow) >>> 0, 4);
            const crc64nvme = crc.toString("base64");
            if (bytes !== expected.bytes || crc64nvme !== expected.crc64nvme) {
                done(new Error("Circuit archive length or full-object checksum differs"));
                return;
            }
            receipt = { bytes, crc64nvme, sha256: sha256.digest("hex") };
            done();
        },
    });
    await pipeline(source, validator, output);
    return receipt;
}

export async function verifyArchiveFile(path, expected = releaseArchive) {
    const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
        const before = await file.stat({ bigint: true });
        if (!before.isFile() || before.nlink !== 1n) {
            throw new Error("Expected a regular, single-link circuit archive");
        }
        if (before.size !== BigInt(expected.bytes)) {
            throw new Error("Circuit archive file differs from its pinned byte count");
        }
        // The inclusive end leaves room to detect one byte beyond the expected size.
        const source = file.createReadStream({ start: 0, end: expected.bytes, autoClose: false });
        const output = new Writable({ write(_chunk, _encoding, done) { done(); } });
        const receipt = await verifyArchiveStream(source, output, expected);
        const after = await file.stat({ bigint: true });
        if (after.size !== before.size || after.ctimeNs !== before.ctimeNs || after.nlink !== before.nlink) {
            throw new Error("Circuit archive file changed during verification");
        }
        return receipt;
    } finally {
        await file.close();
    }
}

export function verifyArchiveHeaders(statusCode, headers, expected = releaseArchive) {
    if (statusCode !== 200 ||
        headers["content-length"] !== String(expected.bytes) ||
        (headers["content-encoding"] ?? "identity") !== "identity" ||
        headers.etag !== expected.eTag ||
        headers["x-amz-checksum-type"] !== "FULL_OBJECT" ||
        headers["x-amz-checksum-crc64nvme"] !== expected.crc64nvme) {
        throw new Error("SP1 circuit archive response differs from the pinned release");
    }
}

function openArchive(method) {
    return new Promise((resolve, reject) => {
        const options = {
            method,
            headers: {
                "if-match": releaseArchive.eTag,
                "x-amz-checksum-mode": "ENABLED",
            },
        };
        const connection = request(releaseArchive.url, options, resolve);
        connection.setTimeout(30_000, () => connection.destroy(new Error("Circuit archive request stalled")));
        connection.once("error", reject);
        connection.end();
    });
}

async function main(args) {
    if (args.length === 1 && args[0] === "--pin") {
        console.log(JSON.stringify(releaseArchive));
        return;
    }
    if (args.length === 2 && args[0] === "--verify-file") {
        const receipt = await verifyArchiveFile(args[1]);
        console.log(JSON.stringify({ ...receipt, source: "LOCAL_FILE" }));
        return;
    }
    if (args.length !== 1 || !["--metadata", "--transfer"].includes(args[0])) {
        throw new Error("Use --pin, --metadata, --transfer, or --verify-file ARCHIVE");
    }
    const transfer = args[0] === "--transfer";
    if (transfer && !process.env.SPV_TASK_SCRATCH) {
        throw new Error("Run circuit archive transfer inside a managed task");
    }

    const response = await openArchive(transfer ? "GET" : "HEAD");
    try {
        verifyArchiveHeaders(response.statusCode, response.headers);
        if (transfer) {
            const receipt = await verifyArchiveStream(response, process.stdout, releaseArchive);
            console.error(JSON.stringify(receipt));
        } else {
            const complete = finished(response);
            response.resume();
            await complete;
            console.log(JSON.stringify({
                ...releaseArchive,
                lastModified: response.headers["last-modified"],
            }));
        }
    } finally {
        response.destroy();
    }
}

if (import.meta.main) {
    await main(process.argv.slice(2));
}
