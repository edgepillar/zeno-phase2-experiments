import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { isV1ProjectionKey, type StateProjectionRow } from "./election-state-projection.mts";

export interface MomentumPatch {
    readonly bytes: Uint8Array;
    readonly maxBytes: number;
    readonly maxRecords: number;
}

function indexRows(rows: readonly StateProjectionRow[]): Map<string, StateProjectionRow> {
    return new Map(rows.map((row) => [row.key.toString("hex"), row]));
}

/** Verify the complete Go patch and return a new projection if any projected write changed a row. */
export function applyV1MomentumPatch(
    rows: readonly StateProjectionRow[], changesHash: Uint8Array, patch: MomentumPatch,
): StateProjectionRow[] | undefined {
    const { bytes, maxBytes, maxRecords } = patch;
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 0 || maxBytes > 0xffff_ffff ||
        !Number.isSafeInteger(maxRecords) || maxRecords < 0 || bytes.byteLength > maxBytes) {
        throw new RangeError("Invalid momentum patch limits or oversized patch");
    }
    const raw = Buffer.from(bytes);
    if (!createHash("sha3-256").update(raw).digest().equals(changesHash)) {
        throw new Error("Momentum patch differs from the authenticated ChangesHash");
    }
    let offset = 0;
    function readBytes(): Buffer {
        let length = 0;
        for (let i = 0, scale = 1; i < 5 && offset < raw.length; i++, scale *= 128) {
            const byte = raw[offset++];
            length += (byte & 127) * scale;
            if (byte >= 128) continue;
            if ((i !== 0 && byte === 0) || length > raw.length - offset) break;
            const start = offset;
            offset += length;
            return raw.subarray(start, offset);
        }
        throw new Error("Invalid momentum patch field length");
    }
    let projected: Map<string, StateProjectionRow> | undefined;
    let changed = false;
    for (let count = 0; offset < raw.length; count++) {
        if (count === maxRecords) throw new RangeError("Momentum patch record limit exceeded");
        const operation = raw[offset++];
        if (operation !== 0 && operation !== 1) throw new Error("Invalid momentum patch operation");
        const key = readBytes();
        const value = operation === 0 ? null : readBytes();
        if (!isV1ProjectionKey(key)) continue;
        projected ??= indexRows(rows);
        const id = key.toString("hex");
        if (value === null || value.length === 0) {
            changed = projected.delete(id) || changed;
        } else if (!projected.get(id)?.value.equals(value)) {
            // Keep only the retained key and value bytes from the patch buffer.
            projected.set(id, { key: Buffer.from(key), value: Buffer.from(value) });
            changed = true;
        }
    }
    return changed && projected ? [...projected.values()] : undefined;
}

/** Fold a Go LevelDB Batch.Dump into a new projection array. */
export function foldV1MomentumPatch(
    rows: readonly StateProjectionRow[], changesHash: Uint8Array, patch: MomentumPatch,
): StateProjectionRow[] {
    return applyV1MomentumPatch(rows, changesHash, patch) ?? [...indexRows(rows).values()];
}
