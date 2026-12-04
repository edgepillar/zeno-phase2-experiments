import { Buffer } from "node:buffer";
import { decodeHeliosJournal, requireHeliosJournalAnchor } from "./helios-journal.mts";
import type { HeliosCheckpoint, HeliosJournal, HeliosJournalMode } from "./helios-journal.mts";

const magic = Buffer.from("ZHP1", "ascii");
const forkOrder = ["genesis", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas"] as const;
const profileBytes = 32 + forkOrder.length * 12;
const profileOffset = magic.length + 1;
const slotOffset = profileOffset + profileBytes;
const journalOffset = slotOffset + 8;
const maxU64 = (1n << 64n) - 1n;

interface Fork {
    readonly epoch: bigint;
    readonly version: string;
}

export interface HeliosSourceProfile {
    readonly genesisValidatorsRoot: string;
    readonly forks: Readonly<Record<(typeof forkOrder)[number], Fork>>;
}

export interface RegisteredHeliosSource {
    readonly programVKey: string;
    readonly registryId: string;
    readonly mode: HeliosJournalMode;
    readonly profile: HeliosSourceProfile;
    readonly maxStorageSlots: number;
}

export interface HeliosSlotWindow {
    readonly earliest: bigint;
    readonly latest: bigint;
}

/** Verifier for one registered wrapper that authenticates the selected program and its public values. */
export type AuthenticateHeliosProof = (programVKey: string, proof: Uint8Array) => Uint8Array | Promise<Uint8Array>;
export type HeliosProofBackends = ReadonlyMap<string, AuthenticateHeliosProof>;

function hex(value: string, size: number, field: string): Buffer {
    if (typeof value !== "string" || value.length !== size * 2 || /[^0-9a-f]/.test(value)) {
        throw new Error(`Invalid Helios ${field}`);
    }
    return Buffer.from(value, "hex");
}

function requireU64(value: bigint, field: string): void {
    if (typeof value !== "bigint" || value < 0n || value > maxU64) throw new RangeError(`Invalid Helios ${field}`);
}

/** Encode the consensus configuration consumed by the pinned Helios programs. */
export function encodeHeliosSourceProfile(profile: HeliosSourceProfile): Buffer {
    const encoded = Buffer.alloc(profileBytes);
    hex(profile.genesisValidatorsRoot, 32, "genesis validators root").copy(encoded);
    let offset = 32;
    for (const name of forkOrder) {
        const fork = profile.forks[name];
        if (!fork) throw new Error(`Missing Helios ${name} fork`);
        requireU64(fork.epoch, `${name} epoch`);
        encoded.writeBigUInt64BE(fork.epoch, offset);
        hex(fork.version, 4, `${name} fork version`).copy(encoded, offset + 8);
        offset += 12;
    }
    return encoded;
}

/** Authenticate the selected SP1 program before checking the profile and inner journal. */
export async function verifySourceBoundHeliosJournal(
    proof: Uint8Array, source: RegisteredHeliosSource, checkpoint: HeliosCheckpoint,
    window: HeliosSlotWindow, backends: HeliosProofBackends,
): Promise<{ registryId: string; expectedCurrentSlot: bigint; journal: HeliosJournal }> {
    const { programVKey, registryId, mode, profile, maxStorageSlots } = source;
    const { earliest, latest } = window;
    const expectedCheckpoint = { ...checkpoint };
    hex(programVKey, 32, "program verification key");
    hex(registryId, 32, "wrapper registry ID");
    if (mode !== "light-client" && mode !== "execution-header") throw new Error("Unsupported Helios journal mode");
    const expectedMode = mode === "light-client" ? 0 : 1;
    const expectedProfile = encodeHeliosSourceProfile(profile);
    requireU64(earliest, "earliest verified slot");
    requireU64(latest, "latest verified slot");
    if (earliest > latest) throw new Error("Invalid Helios slot window");

    const authenticate = backends.get(registryId);
    if (!authenticate) throw new Error("No backend for the registered Helios wrapper");
    const authenticated = await authenticate(programVKey, proof);
    const frame = Buffer.from(authenticated.buffer, authenticated.byteOffset, authenticated.byteLength);
    if (frame.length < journalOffset || !frame.subarray(0, magic.length).equals(magic)) {
        throw new Error("Missing authenticated Helios source journal");
    }
    if (frame[magic.length] !== expectedMode) throw new Error("Helios journal mode differs from registered mode");
    if (!frame.subarray(profileOffset, slotOffset).equals(expectedProfile)) {
        throw new Error("Helios source profile differs from registered configuration");
    }
    const expectedCurrentSlot = frame.readBigUInt64BE(slotOffset);
    if (expectedCurrentSlot < earliest || expectedCurrentSlot > latest) throw new Error("Helios verification slot is outside the accepted window");

    const journal = decodeHeliosJournal(mode, frame.subarray(journalOffset), maxStorageSlots);
    requireHeliosJournalAnchor(journal, expectedCheckpoint);
    if (journal.finalized.slot > expectedCurrentSlot) throw new Error("Helios finalized slot exceeds the authenticated verification slot");
    return { registryId, expectedCurrentSlot, journal };
}
