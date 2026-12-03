import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createSp1V61HeliosBackends } from "./helios-backend.mts";

const fixturePath = process.env.SP1_PLONK_FIXTURE;
const keyPath = process.env.SP1_PLONK_KEY;

test("bounds the supplied public values and registry payload before preparing a backend", () => {
    const wrapper = { registryId: "10".repeat(32), registryPayload: new Uint8Array() };
    for (const length of [0, 2_077]) {
        assert.throws(() => createSp1V61HeliosBackends(wrapper, Buffer.alloc(length), () => assert.fail()),
            /Invalid SP1 Helios public values size/);
    }
    assert.throws(() => createSp1V61HeliosBackends(wrapper, Buffer.of(1), () => assert.fail()),
        /Invalid SP1 Helios wrapper registry payload size/);
});

test("hands the published SP1 proof and its exact values to the selected verifier", {
    skip: fixturePath && keyPath ? false : "Supply SP1_PLONK_FIXTURE and SP1_PLONK_KEY",
}, async () => {
    assert(fixturePath && keyPath);
    const fixture = readFileSync(fixturePath);
    assert.equal(createHash("sha256").update(fixture).digest("hex"),
        "e27f39ff21309ab408ab7a094c40d0ec0d286baa60c279d16302d1c9e1cb3d16");
    const record = JSON.parse(fixture.toString());
    const program = record.programVKey.slice(2);
    const values = Buffer.from(record.publicValues.slice(2), "hex");
    const proof = Buffer.from(record.proofBytes.slice(2), "hex");
    const key = readFileSync(keyPath);
    const registryPayload = Buffer.concat([Buffer.of(1), proof.subarray(36, 68), key]);
    const registryId = createHash("sha3-256").update("zeno:validity-verifier:v1\0").update(registryPayload).digest("hex");
    assert.equal(registryId, "b1a07fecfb131d38e9179b2141199197217074975aba34d1a822c3a9352085f0");

    const selection = { registryId, registryPayload: Buffer.from(registryPayload) };
    const receivedValues = Buffer.from(values);
    const backends = createSp1V61HeliosBackends(selection, receivedValues, async (request) => {
        assert.deepEqual(request.registryPayload, registryPayload);
        assert.deepEqual(request.programVKey, Buffer.from(program, "hex"));
        assert.deepEqual(request.publicValues, values);
        assert.deepEqual(request.wrappedProof, proof);
        request.publicValues.fill(0);
        request.registryPayload.fill(0);
        return true;
    });
    selection.registryPayload.fill(0);
    receivedValues.fill(0);
    assert.deepEqual([...backends.keys()], [registryId]);
    const backend = backends.get(registryId);
    assert(backend);
    const verified = await backend(program, proof);
    assert.deepEqual(verified, values);
    verified.fill(0);
    assert.deepEqual(await backend(program, proof), values);

    const refused = createSp1V61HeliosBackends({ registryId, registryPayload }, values, () => false).get(registryId);
    assert(refused);
    await assert.rejects(Promise.resolve(refused(program, proof)), /SP1 Helios proof verification failed/);

    const otherId = "10".repeat(32);
    const wrongWrapper = createSp1V61HeliosBackends({ registryId: otherId, registryPayload }, values, () => assert.fail()).get(otherId);
    assert(wrongWrapper);
    await assert.rejects(Promise.resolve(wrongWrapper(program, proof)), /registry payload differs from its id/);
});
