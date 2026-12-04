import { Buffer } from "node:buffer";

const wordBytes = 32;
const storageSlotWords = 3;
const maxU64 = (1n << 64n) - 1n;

export type HeliosJournalMode = "light-client" | "execution-header";

export interface HeliosCheckpoint {
    readonly slot: bigint;
    readonly beaconRoot: string;
    readonly syncCommitteeRoot: string;
}

export interface HeliosStorageSlot {
    readonly key: string;
    readonly value: string;
    readonly contractAddress: string;
}

interface HeliosJournalBase {
    readonly previous: HeliosCheckpoint;
    readonly finalized: HeliosCheckpoint;
    readonly nextSyncCommitteeRoot: string;
    readonly executionBlockNumber: bigint;
    readonly executionStateRoot: string;
    readonly storageSlots: readonly HeliosStorageSlot[];
}

export type HeliosJournal = HeliosJournalBase & (
    { readonly mode: "light-client" } |
    { readonly mode: "execution-header"; readonly executionBlockHash: string; readonly executionReceiptsRoot: string }
);

function uint(word: Buffer): bigint {
    return BigInt(`0x${word.toString("hex")}`);
}

function uint64(word: Buffer): bigint {
    const value = uint(word);
    if (value > maxU64) throw new RangeError("Helios integer exceeds uint64");
    return value;
}

/** Decode the canonical v1.3.0 ABI output for an explicitly selected program. */
export function decodeHeliosJournal(mode: HeliosJournalMode, journal: Uint8Array, maxStorageSlots: number): HeliosJournal {
    if (mode !== "light-client" && mode !== "execution-header") throw new Error("Unsupported Helios journal mode");
    if (!Number.isSafeInteger(maxStorageSlots) || maxStorageSlots < 0) throw new RangeError("Invalid storage slot limit");

    const headerMode = mode === "execution-header";
    const fields = headerMode ? 12 : 10;
    const firstSlotByte = (fields + 2) * wordBytes;
    if (journal.length < firstSlotByte) throw new Error("Truncated Helios journal");

    const bytes = Buffer.from(journal.buffer, journal.byteOffset, journal.byteLength);
    const word = (index: number) => bytes.subarray((index + 1) * wordBytes, (index + 2) * wordBytes);
    const hash = (index: number) => word(index).toString("hex");
    if (uint(bytes.subarray(0, wordBytes)) !== BigInt(wordBytes) || uint(word(fields - 1)) !== BigInt(fields * wordBytes)) {
        throw new Error("Invalid Helios journal ABI offset");
    }
    const count = uint(word(fields));
    if (count > BigInt(maxStorageSlots)) throw new RangeError("Helios storage slot limit exceeded");
    if (BigInt(journal.length) !== BigInt(firstSlotByte) + count * BigInt(storageSlotWords * wordBytes)) {
        throw new Error("Helios journal length disagrees with storage slot count");
    }

    const previous = { beaconRoot: hash(0), slot: uint64(word(1)), syncCommitteeRoot: hash(2) };
    const committeeIndex = headerMode ? 9 : 7;
    const finalized = { slot: uint64(word(3)), beaconRoot: hash(4), syncCommitteeRoot: hash(committeeIndex) };
    if (finalized.slot <= previous.slot || finalized.slot % 32n !== 0n) {
        throw new Error("Helios output must advance to an epoch checkpoint");
    }

    const storageSlots: HeliosStorageSlot[] = [];
    for (let index = 0; index < Number(count); index++) {
        const field = fields + 1 + index * storageSlotWords;
        const address = word(field + 2);
        if (address.subarray(0, 12).some((byte) => byte !== 0)) throw new Error("Invalid Helios address padding");
        storageSlots.push({ key: hash(field), value: hash(field + 1), contractAddress: address.subarray(12).toString("hex") });
    }

    const base = {
        previous, finalized, executionStateRoot: hash(5), executionBlockNumber: uint64(word(6)),
        nextSyncCommitteeRoot: hash(committeeIndex + 1), storageSlots,
    };
    if (mode === "light-client") return { ...base, mode };
    return { ...base, mode, executionBlockHash: hash(7), executionReceiptsRoot: hash(8) };
}

/** Check the decoded output against the checkpoint supplied to the source verifier. */
export function requireHeliosJournalAnchor(journal: HeliosJournal, checkpoint: HeliosCheckpoint): void {
    const previous = journal.previous;
    if (previous.slot !== checkpoint.slot || previous.beaconRoot !== checkpoint.beaconRoot ||
        previous.syncCommitteeRoot !== checkpoint.syncCommitteeRoot) {
        throw new Error("Helios journal start differs from the pinned checkpoint");
    }
}
