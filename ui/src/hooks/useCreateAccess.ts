import { useEffect, useState } from "react";
import { getNoTTLVRequest, type AuthMethod } from "../utils/utils";

/**
 * Whether the caller may create or import objects, so the navigation can disable those entries.
 *
 * Optimistic (`true`) until the server answers: access is enforced server-side, this only drives
 * what the menus offer. Without authentication (`"None"`), access is granted without calling the
 * permissions API; if the `/access/create` request fails, access falls back to `false`.
 */
export function useCreateAccess(serverUrl: string, authMethod: AuthMethod, refreshKey = 0): boolean {
    const [hasCreateAccess, setHasCreateAccess] = useState(true);
    const noAuth = authMethod === "None";

    useEffect(() => {
        if (noAuth) return;
        let cancelled = false;
        void getNoTTLVRequest("/access/create", serverUrl)
            .then((response) => {
                if (!cancelled) setHasCreateAccess(response.has_create_permission);
            })
            .catch(() => {
                if (!cancelled) setHasCreateAccess(false);
            });
        return () => {
            cancelled = true;
        };
    }, [serverUrl, noAuth, refreshKey]);

    return noAuth || hasCreateAccess;
}
