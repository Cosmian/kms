import * as wasm from "../wasm/pkg";
import { sendKmipRequest } from "./utils";

export interface RotationPolicyFormValues {
    enrollKeyset: boolean;
    rotateInterval?: number | null;
    rotateOffset?: number | null;
}

/**
 * Apply optional keyset rotation attributes (`rotate_interval`, `rotate_offset`, `rotate_name`)
 * on a newly created key or certificate.
 */
export const applyRotationPolicy = async (
    objectId: string,
    values: RotationPolicyFormValues,
    serverUrl: string,
    requireEnrollForParams = false,
): Promise<void> => {
    if (requireEnrollForParams && !values.enrollKeyset) return;

    if (requireEnrollForParams && values.enrollKeyset) {
        const req = wasm.set_rotate_name_ttlv_request(objectId, objectId);
        await sendKmipRequest(req, serverUrl);
    }
    if (values.rotateInterval != null) {
        const req = wasm.set_rotate_interval_ttlv_request(objectId, BigInt(values.rotateInterval));
        await sendKmipRequest(req, serverUrl);
    }
    if (values.rotateOffset != null) {
        const req = wasm.set_rotate_offset_ttlv_request(objectId, BigInt(values.rotateOffset));
        await sendKmipRequest(req, serverUrl);
    }
    if (!requireEnrollForParams && values.enrollKeyset) {
        const req = wasm.set_rotate_name_ttlv_request(objectId, objectId);
        await sendKmipRequest(req, serverUrl);
    }
};
