import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { decodeHeliosJournal, requireHeliosJournalAnchor } from "./helios-journal.mts";
import type { HeliosCheckpoint, HeliosJournal, HeliosJournalMode, HeliosStorageSlot } from "./helios-journal.mts";

const magic = Buffer.from("ZHP1", "ascii");
const forkOrder = ["genesis", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas"] as const;
const profileBytes = 32 + forkOrder.length * 12;
const profileOffset = magic.length + 1;
const slotOffset = profileOffset + profileBytes;
const journalOffset = slotOffset + 8;
const maxU64 = (1n << 64n) - 1n;
const policyTag = Buffer.from("ZHI1", "ascii");
const receiptTag = Buffer.from("ZHR1", "ascii");
const policyBytes = 254;
const receiptHeaderBytes = receiptTag.length + 32;
const lightClientBaseJournalBytes = 384;
const storageSlotBytes = 96;
const maxLightClientStorageSlots = 16;
const maxExecutionHeaderStorageSlots = 15;
export const maxHeliosVerifierReceiptBytes =
    receiptHeaderBytes + journalOffset + lightClientBaseJournalBytes + maxLightClientStorageSlots * storageSlotBytes;

export function hasHeliosVerifierReceiptTag(publicValues: Uint8Array): boolean {
    return Buffer.from(publicValues.subarray(0, receiptTag.length)).equals(receiptTag);
}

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

type HeliosVerifierPolicy = Omit<RegisteredHeliosSource, "registryId">;
type RegisteredHeliosVerifier = Pick<RegisteredHeliosSource, "registryId" | "programVKey">;

interface VerifiedHeliosJournal {
    readonly registryId: string;
    readonly expectedCurrentSlot: bigint;
    readonly journal: HeliosJournal;
}


interface SelectedJournal {
    readonly mode: HeliosJournalMode;
    readonly profile: Buffer;
    readonly maxStorageSlots: number;
    readonly checkpoint: HeliosCheckpoint;
    readonly window: HeliosSlotWindow;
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

function selectJournal(
    source: HeliosVerifierPolicy, checkpoint: HeliosCheckpoint, window: HeliosSlotWindow,
): SelectedJournal {
    const { mode, profile, maxStorageSlots } = source;
    const { earliest, latest } = window;
    if (mode !== "light-client" && mode !== "execution-header") throw new Error("Unsupported Helios journal mode");
    const sourceProfile = encodeHeliosSourceProfile(profile);
    requireU64(earliest, "earliest verified slot");
    requireU64(latest, "latest verified slot");
    if (earliest > latest) throw new Error("Invalid Helios slot window");
    return { mode, profile: sourceProfile, maxStorageSlots, checkpoint: { ...checkpoint }, window: { earliest, latest } };
}

function readSourceFrame(authenticated: Uint8Array, selected: SelectedJournal) {
    const { mode, profile, checkpoint, window, maxStorageSlots } = selected;
    const frame = Buffer.from(authenticated.buffer, authenticated.byteOffset, authenticated.byteLength);
    if (frame.length < journalOffset || !frame.subarray(0, magic.length).equals(magic)) {
        throw new Error("Missing authenticated Helios source journal");
    }
    if (frame[magic.length] !== (mode === "light-client" ? 0 : 1)) {
        throw new Error("Helios journal mode differs from registered mode");
    }
    if (!frame.subarray(profileOffset, slotOffset).equals(profile)) {
        throw new Error("Helios source profile differs from registered configuration");
    }
    const expectedCurrentSlot = frame.readBigUInt64BE(slotOffset);
    if (expectedCurrentSlot < window.earliest || expectedCurrentSlot > window.latest) {
        throw new Error("Helios verification slot is outside the accepted window");
    }

    const journal = decodeHeliosJournal(mode, frame.subarray(journalOffset), maxStorageSlots);
    requireHeliosJournalAnchor(journal, checkpoint);
    if (journal.finalized.slot > expectedCurrentSlot) throw new Error("Helios finalized slot exceeds the authenticated verification slot");
    return { expectedCurrentSlot, journal };
}

/** Authenticate the selected SP1 program before checking the profile and inner journal. */
export async function verifySourceBoundHeliosJournal(
    proof: Uint8Array, source: RegisteredHeliosSource, checkpoint: HeliosCheckpoint,
    window: HeliosSlotWindow, backends: HeliosProofBackends,
): Promise<{ registryId: string; expectedCurrentSlot: bigint; journal: HeliosJournal }> {
    const { programVKey, registryId } = source;
    hex(programVKey, 32, "program verification key");
    hex(registryId, 32, "wrapper registry ID");
    const selected = selectJournal(source, checkpoint, window);

    const authenticate = backends.get(registryId);
    if (!authenticate) throw new Error("No backend for the registered Helios wrapper");
    const authenticated = await authenticate(programVKey, proof);
    return { registryId, ...readSourceFrame(authenticated, selected) };
}

function encodeSelectedPolicy(programVKey: string, selected: SelectedJournal): Buffer {
    const { mode, profile, maxStorageSlots, checkpoint, window } = selected;
    const program = hex(programVKey, 32, "program verification key");
    if (!program.some((byte) => byte !== 0)) throw new Error("Empty Helios program verification key");
    const storageLimit = mode === "light-client" ? maxLightClientStorageSlots : maxExecutionHeaderStorageSlots;
    if (!Number.isInteger(maxStorageSlots) || maxStorageSlots < 0 || maxStorageSlots > storageLimit) {
        throw new RangeError("Invalid Helios verifier storage slot limit");
    }
    requireU64(checkpoint.slot, "checkpoint slot");

    const policy = Buffer.alloc(policyBytes);
    policyTag.copy(policy);
    policy[4] = mode === "light-client" ? 0 : 1;
    program.copy(policy, 5);
    profile.copy(policy, 37);
    policy.writeBigUInt64BE(checkpoint.slot, 165);
    hex(checkpoint.beaconRoot, 32, "checkpoint beacon root").copy(policy, 173);
    hex(checkpoint.syncCommitteeRoot, 32, "checkpoint sync committee root").copy(policy, 205);
    policy.writeBigUInt64BE(window.earliest, 237);
    policy.writeBigUInt64BE(window.latest, 245);
    policy[253] = maxStorageSlots;
    return policy;
}

/** Encode the ZHI1 bytes supplied to the v6.8.1 Helios verifier guest. */
export function encodeHeliosVerifierPolicy(
    source: HeliosVerifierPolicy, checkpoint: HeliosCheckpoint, window: HeliosSlotWindow,
): Buffer {
    return encodeSelectedPolicy(source.programVKey, selectJournal(source, checkpoint, window));
}

async function authenticateHeliosVerifierReceipt(
    proof: Uint8Array, verifier: RegisteredHeliosVerifier,
    source: HeliosVerifierPolicy, checkpoint: HeliosCheckpoint, window: HeliosSlotWindow,
    backends: HeliosProofBackends,
) {
    const { registryId, programVKey } = verifier;
    hex(registryId, 32, "verifier guest registry ID");
    const program = hex(programVKey, 32, "verifier guest program verification key");
    if (!program.some((byte) => byte !== 0)) throw new Error("Empty Helios verifier guest program verification key");
    const selected = selectJournal(source, checkpoint, window);
    const digest = createHash("sha256").update(encodeSelectedPolicy(source.programVKey, selected)).digest();

    const authenticate = backends.get(registryId);
    if (!authenticate) throw new Error("No backend for the registered Helios verifier guest");
    const authenticated = await authenticate(programVKey, proof);
    if (authenticated.byteLength < receiptHeaderBytes || authenticated.byteLength > maxHeliosVerifierReceiptBytes) {
        throw new Error("Invalid authenticated Helios verifier receipt size");
    }
    const receipt = Buffer.from(authenticated);
    if (!hasHeliosVerifierReceiptTag(receipt)) {
        throw new Error("Missing authenticated Helios verifier receipt tag");
    }
    if (!receipt.subarray(receiptTag.length, receiptHeaderBytes).equals(digest)) {
        throw new Error("Helios verifier receipt differs from the accepted policy");
    }
    const verified = { registryId, ...readSourceFrame(receipt.subarray(receiptHeaderBytes), selected) };
    return { verified, programVKey, receipt, policyDigest: digest };
}

/** Authenticate the registered verifier guest and bind its receipt to the accepted pre-state. */
export async function verifyHeliosVerifierReceipt(
    proof: Uint8Array, verifier: RegisteredHeliosVerifier,
    source: HeliosVerifierPolicy, checkpoint: HeliosCheckpoint, window: HeliosSlotWindow,
    backends: HeliosProofBackends,
): Promise<VerifiedHeliosJournal> {
    const result = await authenticateHeliosVerifierReceipt(proof, verifier, source, checkpoint, window, backends);
    return result.verified;
}

/** Select the expected storage observation from a verified checkpoint update. */
export async function verifyHeliosStorageObservation(
    proof: Uint8Array, verifier: RegisteredHeliosVerifier,
    source: HeliosVerifierPolicy, checkpoint: HeliosCheckpoint, window: HeliosSlotWindow,
    expected: HeliosStorageSlot, backends: HeliosProofBackends,
) {
    const { contractAddress, key, value } = expected;
    hex(contractAddress, 20, "storage contract address");
    hex(key, 32, "storage key");
    hex(value, 32, "storage value");
    const { verified, programVKey, receipt, policyDigest } = await authenticateHeliosVerifierReceipt(
        proof, verifier, source, checkpoint, window, backends,
    );
    const { journal, registryId, expectedCurrentSlot } = verified;
    const slots = journal.storageSlots.filter((slot) => slot.contractAddress === contractAddress && slot.key === key);
    if (slots.length !== 1) throw new Error("Expected one matching Helios storage observation");
    const observation = slots[0];
    if (observation.value !== value) throw new Error("Helios storage value differs from the expected value");

    return {
        registryId, programVKey, expectedCurrentSlot,
        policySha256: policyDigest.toString("hex"),
        receiptSha256: createHash("sha256").update(receipt).digest("hex"),
        previous: journal.previous,
        finalized: journal.finalized,
        nextSyncCommitteeRoot: journal.nextSyncCommitteeRoot,
        executionBlockNumber: journal.executionBlockNumber,
        executionStateRoot: journal.executionStateRoot,
        observation,
    };
}
