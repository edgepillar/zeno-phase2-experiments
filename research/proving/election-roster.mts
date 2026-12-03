import { createHash } from "node:crypto";

const maxU64 = (1n << 64n) - 1n;
const maxI64 = (1n << 63n) - 1n;
const maxU256 = (1n << 256n) - 1n;
const domain = Buffer.from("zeno:election-roster:v1\0", "ascii");
const pillarName = /^[a-zA-Z0-9]+(?:[-._][a-zA-Z0-9]+)*$/;

export interface ElectionClock {
    readonly chainIdentifier: bigint;
    readonly genesisTime: bigint;
    readonly tickSeconds: bigint;
}

/** Headers supplied by the authenticated chain verifier. */
export interface ElectionBoundaryHeader {
    readonly chainIdentifier: bigint;
    readonly height: bigint;
    readonly timestamp: bigint;
    readonly hash: string;
    readonly previousHash: string;
}

export interface ElectionPillar {
    readonly name: string;
    readonly producingAddress: string;
    readonly weightBaseUnits: bigint;
}

function requireU64(value: bigint, field: string): void {
    if (typeof value !== "bigint" || value < 0n || value > maxU64) throw new RangeError(`Invalid ${field}`);
}

function fixedHex(value: string, bytes: number): boolean {
    return typeof value === "string" && value.length === bytes * 2 && !/[^0-9a-f]/.test(value);
}

/** The pinned Go election's exclusive proof-time cutoff, in Unix seconds. */
export function electionProofCutoff(clock: ElectionClock, tick: bigint): bigint {
    requireU64(clock.genesisTime, "genesis time");
    requireU64(clock.tickSeconds, "tick length");
    requireU64(tick, "tick");
    if (clock.tickSeconds === 0n || tick > maxI64) throw new RangeError("Invalid election tick");
    const cutoff = clock.genesisTime + (tick < 2n ? 1n : (tick - 1n) * clock.tickSeconds);
    requireU64(cutoff, "proof-time cutoff");
    return cutoff;
}

/** Select the last header before the cutoff using its adjacent authenticated successor. */
export function verifyElectionBoundary<T extends ElectionBoundaryHeader>(
    clock: ElectionClock, tick: bigint, before: T, after: ElectionBoundaryHeader,
): T {
    requireU64(clock.chainIdentifier, "chain identifier");
    const cutoff = electionProofCutoff(clock, tick);
    for (const header of [before, after]) {
        requireU64(header.height, "momentum height");
        requireU64(header.timestamp, "momentum timestamp");
        if (header.height === 0n || header.chainIdentifier !== clock.chainIdentifier || !fixedHex(header.hash, 32)
            || !fixedHex(header.previousHash, 32) || header.timestamp < clock.genesisTime) {
            throw new Error("Invalid election boundary header");
        }
    }
    if (after.height !== before.height + 1n || after.previousHash !== before.hash) {
        throw new Error("Election boundary requires adjacent linked momentums");
    }
    if (before.timestamp >= cutoff || after.timestamp < cutoff) {
        throw new Error("The linked momentums do not bracket the proof-time cutoff");
    }
    return before;
}

/** Encode the candidate StateRoot value for an entire, canonically ordered eligible roster. */
export function encodeElectionRosterCommitment(chainIdentifier: bigint, height: bigint, pillars: readonly ElectionPillar[]): Buffer {
    requireU64(chainIdentifier, "chain identifier");
    requireU64(height, "checkpoint height");
    if (height === 0n || pillars.length === 0 || pillars.length > 0xffff_ffff) {
        throw new Error("Invalid roster size or checkpoint height");
    }
    const context = Buffer.alloc(20);
    context.writeBigUInt64BE(chainIdentifier, 0);
    context.writeBigUInt64BE(height, 8);
    context.writeUInt32BE(pillars.length, 16);
    const digest = createHash("sha3-256").update(domain).update(context);

    const names = new Set<string>();
    let previous: ElectionPillar | undefined;
    for (const pillar of pillars) {
        if (pillar.name.length > 40 || pillarName.exec(pillar.name)?.[0] !== pillar.name || names.has(pillar.name)) {
            throw new Error("Invalid or duplicate Pillar name");
        }
        if (!fixedHex(pillar.producingAddress, 20)) throw new Error("Invalid producing address");
        const weight = pillar.weightBaseUnits;
        if (typeof weight !== "bigint" || weight < 0n || weight > maxU256) throw new Error("Invalid Pillar weight");
        if (previous && (weight > previous.weightBaseUnits || (weight === previous.weightBaseUnits && pillar.name < previous.name))) {
            throw new Error("Pillars must follow the native weight and name order");
        }
        names.add(pillar.name);
        previous = pillar;
        digest.update(Buffer.of(pillar.name.length));
        digest.update(pillar.name, "ascii");
        digest.update(Buffer.from(pillar.producingAddress, "hex"));
        digest.update(Buffer.from(weight.toString(16).padStart(64, "0"), "hex"));
    }
    return Buffer.concat([context.subarray(16), digest.digest()]);
}

/** Verify the roster against the exact value authenticated by the checkpoint's storage proof. */
export function verifyElectionRosterCommitment(
    chainIdentifier: bigint, height: bigint, pillars: readonly ElectionPillar[], authenticatedValue: Uint8Array,
): void {
    const encoded = encodeElectionRosterCommitment(chainIdentifier, height, pillars);
    if (!encoded.equals(authenticatedValue)) throw new Error("Election roster commitment mismatch");
}
