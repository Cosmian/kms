import { useEffect, useState } from "react";
import { fetchAuthMethod, getNoTTLVRequest, type AuthMethod } from "../utils/utils";

/**
 * Whether the caller may create or import objects, so the navigation can disable those entries.
 *
 * Optimistic (`true`) until the server answers: access is enforced server-side, this only drives
 * what the menus offer. Without authentication (`"None"`), access is granted without calling the
 * permissions API; if the auth method or `/access/create` request fails, access falls back to
 * `false`.
 */
export function useCreateAccess(serverUrl: string, refreshKey = 0): boolean {
    const [hasCreateAccess, setHasCreateAccess] = useState(true);

    useEffect(() => {
        let cancelled = false;
        (async () => {
            let method: AuthMethod = undefined;
            try {
                method = await fetchAuthMethod(serverUrl);
            } catch {
                /* ignore */
            }
            if (method === "None") {
                if (!cancelled) setHasCreateAccess(true);
                return;
            }
            try {
                const response = await getNoTTLVRequest("/access/create", serverUrl);
                if (!cancelled) setHasCreateAccess(response.has_create_permission);
            } catch {
                if (!cancelled) setHasCreateAccess(false);
            }
        })();
        return () => {
            cancelled = true;
        };
    }, [serverUrl, refreshKey]);

    return hasCreateAccess;
}
