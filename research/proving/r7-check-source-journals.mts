import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { decodeHeliosJournal } from "./helios-journal.mts";
import { encodeHeliosSourceProfile, type HeliosSourceProfile } from "./helios-source-journal.mts";

const transcript = process.argv[2];
assert.ok(transcript, "Supply the patched guest execution transcript");
const records = readFileSync(transcript, "utf8");
const baseline = JSON.parse(readFileSync(new URL("./helios-release-execution/results.json", import.meta.url), "utf8"));
const sha256 = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
assert.equal(baseline.source_commit, "0dd8749f1e6c2c2302cd92931f8af63a6330af08");

const profiles = new Map([...records.matchAll(/^R7_EXPECTED_PROFILE (current|transition) ([0-9a-f]{272})$/gm)]
    .map(([, label, value]) => [label, Buffer.from(value, "hex")]));
assert.equal(profiles.size, 2);
const rows = [...records.matchAll(/^R7_RELEASE_JOURNAL (current|transition) (light-client|execution-header) ([0-9a-f]+)$/gm)];
assert.equal(rows.length, 4);

const seen = new Set<string>();
for (const [, fixture, label, hex] of rows) {
    assert.ok(label === "light-client" || label === "execution-header");
    const modeByte = label === "light-client" ? 0 : 1;
    const original = baseline.journals.find((row: { fixture: string; mode: string }) =>
        row.fixture === fixture && row.mode === label);
    assert.ok(original);
    assert.equal(hex.length, 2 * (141 + original.bytes));
    const framed = Buffer.from(hex, "hex");
    const profile = profiles.get(fixture);
    assert.ok(profile);
    assert.equal(framed.toString("ascii", 0, 4), "ZHP1");
    assert.equal(framed[4], modeByte);
    assert.deepEqual(framed.subarray(5, 141), profile);
    const forks = ["genesis", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas"] as const;
    const scope: HeliosSourceProfile = {
        genesisValidatorsRoot: profile.toString("hex", 0, 32),
        forks: Object.fromEntries(forks.map((name, index) => {
            const offset = 32 + 12 * index;
            return [name, { epoch: profile.readBigUInt64BE(offset), version: profile.toString("hex", offset + 8, offset + 12) }];
        })) as HeliosSourceProfile["forks"],
    };
    assert.deepEqual(encodeHeliosSourceProfile(scope), profile.subarray(0, 128));
    const inner = framed.subarray(141);
    assert.equal(sha256(inner), original.abi_sha256);
    const journal = decodeHeliosJournal(label, inner, 1);
    const verificationSlot = profile.readBigUInt64BE(128);
    assert.ok(verificationSlot >= journal.finalized.slot);
    assert.deepEqual([Number(journal.previous.slot), Number(journal.finalized.slot)],
        [original.previous, original.finalized]);
    assert.equal(journal.storageSlots.length, 1);
    seen.add(fixture + "/" + label);
    console.log("R7_SOURCE_PROFILE_RESULT " + JSON.stringify({
        fixture, mode: label, bytes: framed.length, frame_sha256: sha256(framed), inner_sha256: sha256(inner),
        profile_sha256: sha256(profile.subarray(0, 128)), verification_slot: Number(verificationSlot),
        gloas_epoch: Number(scope.forks.gloas.epoch), previous: original.previous, finalized: original.finalized,
    }));
}
assert.equal(seen.size, 4);
