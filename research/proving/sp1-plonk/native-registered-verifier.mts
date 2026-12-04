import { Buffer } from "node:buffer";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, type BigIntStats } from "node:fs";
import { isAbsolute } from "node:path";
import { hasHeliosVerifierReceiptTag, maxHeliosVerifierReceiptBytes } from "../helios-source-journal.mts";
import type { HistoricalValidityProof } from "../validity-acceptance-history.mts";

export interface RegisteredVerifierExecutable {
    readonly path: string;
    readonly bytes: number;
    readonly sha256: string;
}

export const maxVerifierPublicValuesBytes = 2_076;
export const verifierRegistryPayloadBytes = 34_401;

export function supportsNativeVerifierPublicValues(publicValues: Uint8Array): boolean {
    const size = publicValues.byteLength;
    return size > 0 && (size <= maxVerifierPublicValuesBytes ||
        (size <= maxHeliosVerifierReceiptBytes && hasHeliosVerifierReceiptTag(publicValues)));
}

/** Encode the bounded request accepted by the standalone Go verifier. */
export function encodeNativeRegisteredProof(proof: HistoricalValidityProof): string {
    const { registryPayload, programVKey, publicValues, wrappedProof } = proof;
    if (registryPayload.byteLength !== verifierRegistryPayloadBytes || programVKey.byteLength !== 32 ||
        !supportsNativeVerifierPublicValues(publicValues) || wrappedProof.byteLength !== 964) {
        throw new RangeError("Invalid verification input size");
    }
    return JSON.stringify({
        registryPayload: Buffer.from(registryPayload).toString("base64"),
        programVKey: Buffer.from(programVKey).toString("base64"),
        publicValues: Buffer.from(publicValues).toString("base64"),
        wrappedProof: Buffer.from(wrappedProof).toString("base64"),
    });
}

function requireExecutableIdentity(path: string, expected: BigIntStats): void {
    const current = lstatSync(path, { bigint: true });
    if (current.dev !== expected.dev || current.ino !== expected.ino ||
        current.size !== expected.size || current.ctimeNs !== expected.ctimeNs) {
        throw new Error("Native SP1 verifier executable changed during verification");
    }
}

function checkExecutable({ path, bytes, sha256 }: RegisteredVerifierExecutable): BigIntStats {
    if (!isAbsolute(path)) throw new RangeError("Expected an absolute verifier executable path");
    if (!Number.isSafeInteger(bytes) || bytes <= 0 || typeof sha256 !== "string" || !/^[0-9a-f]{64}$/.test(sha256)) {
        throw new RangeError("Invalid captured verifier executable fingerprint");
    }
    const handle = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
        const identity = fstatSync(handle, { bigint: true });
        if (!identity.isFile() || identity.nlink !== 1n || (identity.mode & 0o111n) === 0n) {
            throw new Error("Expected a regular, single-link verifier executable");
        }
        if (identity.size !== BigInt(bytes)) {
            throw new Error("Native SP1 verifier executable differs from its captured size");
        }
        const hash = createHash("sha256");
        const buffer = Buffer.alloc(Math.min(bytes, 64 << 10));
        let remaining = bytes;
        while (remaining > 0) {
            const read = readSync(handle, buffer, 0, Math.min(buffer.length, remaining), null);
            if (read === 0) throw new Error("Native SP1 verifier executable was truncated");
            remaining -= read;
            hash.update(buffer.subarray(0, read));
        }
        if (hash.digest("hex") !== sha256) {
            throw new Error("Native SP1 verifier executable differs from its captured SHA-256");
        }
        requireExecutableIdentity(path, identity);
        return identity;
    } finally {
        closeSync(handle);
    }
}

/** Run the source-bound verifier from an owned directory against one historical request. */
export function verifyNativeRegisteredProof(executable: RegisteredVerifierExecutable, proof: HistoricalValidityProof): boolean {
    const input = encodeNativeRegisteredProof(proof);
    const { path } = executable;
    const identity = checkExecutable(executable);
    const result = spawnSync(path, [], {
        input,
        env: {},
        timeout: 5_000,
        stdio: ["pipe", "pipe", "ignore"],
        encoding: "utf8",
        maxBuffer: 256,
    });
    requireExecutableIdentity(path, identity);
    if (result.error || result.signal !== null || result.status === null) {
        throw new Error("Native SP1 verifier did not complete", { cause: result.error });
    }
    if (result.status !== 0) return false;
    assertNativeVerifierReceipt(input, result.stdout);
    return true;
}

/** Require the verifier's success receipt to name the exact serialized request. */
export function assertNativeVerifierReceipt(input: string, output: string): void {
    const digest = createHash("sha256").update(input).digest("hex");
    if (output !== `sp1-plonk-v6.1.0 verified ${digest}\n`) {
        throw new Error("Native SP1 verifier returned an invalid receipt");
    }
}
