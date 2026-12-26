import { useEffect, useState } from "react";
import { fetchAuthMethod, getNoTTLVRequest, type AuthMethod } from "../utils/utils";

/**
 * Whether the caller may create or import objects, so the navigation can disable those entries.
 *
 * Optimistic (`true`) until the server answers: access is enforced server-side, this only drives
 * what the menus offer. Without authentication, or when the method cannot be determined (server
 * not yet reachable), access is granted without calling the permissions API.
 */
export function useCreateAccess(serverUrl: string): boolean {
    const [hasCreateAccess, setHasCreateAccess] = useState(true);

    useEffect(() => {
        let cancelled = false;
        (async () => {
            let method: AuthMethod | null = null;
            try {
                method = await fetchAuthMethod(serverUrl);
            } catch {
                /* ignore */
            }
            if (method === "None" || method === null) {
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
    }, [serverUrl]);

    return hasCreateAccess;
}
