import { Buffer } from "node:buffer";
import type { StateProjectionRow } from "./election-state-projection.mts";

const sporkRecords = Buffer.from("0301b3b6e5adcb4d00bc76318c6318c6318c6318c60401", "hex");
const wordBytes = 32;
// go-zenon Spork.Data packs ID, name offset, description offset, active flag and height.
const sporkHeadBytes = 5 * wordBytes;

function readWord(value: Buffer, offset: number): bigint {
    return BigInt(`0x${value.toString("hex", offset, offset + wordBytes)}`);
}

function packedStringEnd(value: Buffer, offset: number): number | undefined {
    const start = offset + wordBytes;
    if (start > value.length) return undefined;
    const length = readWord(value, offset);
    if (length > BigInt(value.length - start)) return undefined;
    const end = start + Math.ceil(Number(length) / wordBytes) * wordBytes;
    if (end > value.length || value.subarray(start + Number(length), end).some((byte) => byte !== 0)) return undefined;
    return end;
}

/** Read the selected release spork from a projection authenticated by the caller. */
export function isReleaseSporkEnforcedAt(
    rows: readonly StateProjectionRow[], sporkId: Buffer, height: bigint,
): boolean {
    const key = Buffer.concat([sporkRecords, sporkId]);
    const spork = rows.find((row) => row.key.equals(key))?.value;
    if (!spork || spork.length < sporkHeadBytes + 2 * wordBytes || spork.length % wordBytes !== 0 ||
        !spork.subarray(0, wordBytes).equals(sporkId)) return false;
    if (readWord(spork, 3 * wordBytes) !== 1n || readWord(spork, 4 * wordBytes) !== height ||
        readWord(spork, wordBytes) !== BigInt(sporkHeadBytes)) return false;
    const nameEnd = packedStringEnd(spork, sporkHeadBytes);
    return nameEnd !== undefined && readWord(spork, 2 * wordBytes) === BigInt(nameEnd) &&
        packedStringEnd(spork, nameEnd) === spork.length;
}

export function readActivationSporkPin(value: unknown, required: boolean): string | undefined {
    if (value === undefined) {
        if (required) throw new Error("Missing independent StateRoot activation spork pin");
        return undefined;
    }
    if (typeof value !== "string" || value.length !== 64 || /[^0-9a-f]/.test(value)) {
        throw new Error("Invalid pinned StateRoot spork ID");
    }
    if (value === "0".repeat(64)) throw new Error("The pinned StateRoot spork ID must be nonzero");
    return value;
}

/** Check the spork record in an already verified first V1 projection. */
export function verifyActivationSpork(
    rows: readonly StateProjectionRow[], sporkId: string, enforcementHeight: number,
): void {
    if (!isReleaseSporkEnforcedAt(rows, Buffer.from(sporkId, "hex"), BigInt(enforcementHeight))) {
        throw new Error("The initial V1 projection does not contain the pinned activated StateRoot spork");
    }
}
