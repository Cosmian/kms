import * as wasm from "../wasm/pkg";
import { sendKmipRequest } from "./utils";

export interface RotationPolicyValues {
    enrollKeyset?: boolean;
    // antd InputNumber reports a cleared field as null
    rotateInterval?: number | null;
    rotateOffset?: number | null;
}

const applyRotationSchedule = async (id: string, { rotateInterval, rotateOffset }: RotationPolicyValues, serverUrl: string) => {
    if (rotateInterval != null) {
        await sendKmipRequest(wasm.set_rotate_interval_ttlv_request(id, BigInt(rotateInterval)), serverUrl);
    }
    if (rotateOffset != null) {
        await sendKmipRequest(wasm.set_rotate_offset_ttlv_request(id, BigInt(rotateOffset)), serverUrl);
    }
};

/** Enroll an issued certificate before setting its schedule, without rolling back issuance on failure. */
export const applyCertificateRotationPolicy = async (id: string, values: RotationPolicyValues, serverUrl: string): Promise<void> => {
    if (!values.enrollKeyset) return;

    await sendKmipRequest(wasm.set_rotate_name_ttlv_request(id, id), serverUrl);
    await applyRotationSchedule(id, values, serverUrl);
};

/**
 * Apply the rotation policy of a create form to the key that was just created (`anchorId`: the key, or the
 * private key of a pair). When a step fails, destroy `createdIds` so a failed form leaves no key behind,
 * then rethrow the original error.
 */
export const applyRotationPolicy = async (
    anchorId: string,
    values: RotationPolicyValues,
    serverUrl: string,
    createdIds: string[] = [anchorId],
): Promise<void> => {
    try {
        await applyRotationSchedule(anchorId, values, serverUrl);
        if (values.enrollKeyset) {
            // the keyset name must equal the key id
            await sendKmipRequest(wasm.set_rotate_name_ttlv_request(anchorId, anchorId), serverUrl);
        }
    } catch (e) {
        for (const id of createdIds) {
            try {
                await sendKmipRequest(wasm.destroy_ttlv_request(id, true), serverUrl);
            } catch {
                /* best-effort cleanup: report the original error */
            }
        }
        throw e;
    }
};
