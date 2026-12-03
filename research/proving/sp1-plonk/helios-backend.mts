import { Buffer } from "node:buffer";
import type { AuthenticateHeliosProof, HeliosProofBackends } from "../helios-source-journal.mts";
import type { VerifyRegisteredValidityProof } from "../validity-acceptance-history.mts";
import { maxVerifierPublicValuesBytes, verifierRegistryPayloadBytes } from "./native-registered-verifier.mts";
import { sp1V61VerifierInputs } from "./statement.mts";

interface Sp1WrapperRegistration {
    readonly registryId: string;
    readonly registryPayload: Uint8Array;
}

/** Bind the received public values to one registered v6.1.0 proof backend. */
export function createSp1V61HeliosBackends(
    registration: Sp1WrapperRegistration, receivedPublicValues: Uint8Array,
    verifyRegisteredProof: VerifyRegisteredValidityProof,
): HeliosProofBackends {
    if (receivedPublicValues.byteLength === 0 || receivedPublicValues.byteLength > maxVerifierPublicValuesBytes) {
        throw new RangeError("Invalid SP1 Helios public values size");
    }
    if (registration.registryPayload.byteLength !== verifierRegistryPayloadBytes) {
        throw new RangeError("Invalid SP1 Helios wrapper registry payload size");
    }
    const wrapper = { registryId: registration.registryId, registryPayload: Buffer.from(registration.registryPayload) };
    const publicValues = Buffer.from(receivedPublicValues);
    const authenticate: AuthenticateHeliosProof = async (program, wrappedProof) => {
        const [programVKey] = sp1V61VerifierInputs(program, wrapper, publicValues, wrappedProof);
        const verified = await verifyRegisteredProof({
            registryPayload: Buffer.from(wrapper.registryPayload), programVKey,
            publicValues: Buffer.from(publicValues), wrappedProof: Buffer.from(wrappedProof),
        });
        if (verified !== true) throw new Error("SP1 Helios proof verification failed");
        return Buffer.from(publicValues);
    };
    return new Map([[wrapper.registryId, authenticate]]);
}
