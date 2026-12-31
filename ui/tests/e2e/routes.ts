/**
 * Centralised KMS UI route map for E2E tests.
 *
 * Keep all UI path strings here.  Individual spec files import only the routes
 * they need, avoiding duplicated string literals.  `sitemap.spec.ts` imports
 * `ALL_ROUTES` to run a single navigation pass across the entire application.
 */

interface Route {
    /** Human-readable label used as part of the Playwright test name. */
    name: string;
    /** URL path relative to the Playwright baseURL (starts with /ui). */
    path: string;
    /**
     * CSS selector used by `sitemap.spec.ts` to verify the page rendered.
     * Defaults to `[data-testid="submit-btn"]` if omitted (form pages).
     * List / info pages that render a heading but no submit button should
     * set this to `'h1'`.
     */
    locator?: string;
}

// ── Symmetric Key routes ─────────────────────────────────────────────────────
const SYM_KEY_ROUTES: Route[] = [
    { name: "create", path: "/ui/sym/keys/create" },
    { name: "export", path: "/ui/sym/keys/export" },
    { name: "import", path: "/ui/sym/keys/import" },
    { name: "rekey", path: "/ui/sym/keys/rekey" },
    { name: "activate", path: "/ui/sym/keys/activate" },
    { name: "disable", path: "/ui/sym/keys/disable" },
    { name: "enable", path: "/ui/sym/keys/enable" },
    { name: "revoke", path: "/ui/sym/keys/revoke" },
    { name: "destroy", path: "/ui/sym/keys/destroy" },
    { name: "encrypt", path: "/ui/sym/encrypt" },
    { name: "decrypt", path: "/ui/sym/decrypt" },
];

// ── RSA Key routes ───────────────────────────────────────────────────────────
const RSA_KEY_ROUTES: Route[] = [
    { name: "create", path: "/ui/rsa/keys/create" },
    { name: "export", path: "/ui/rsa/keys/export" },
    { name: "import", path: "/ui/rsa/keys/import" },
    { name: "rekey", path: "/ui/rsa/keys/rekey" },
    { name: "activate", path: "/ui/rsa/keys/activate" },
    { name: "disable", path: "/ui/rsa/keys/disable" },
    { name: "enable", path: "/ui/rsa/keys/enable" },
    { name: "revoke", path: "/ui/rsa/keys/revoke" },
    { name: "destroy", path: "/ui/rsa/keys/destroy" },
    { name: "encrypt", path: "/ui/rsa/encrypt" },
    { name: "decrypt", path: "/ui/rsa/decrypt" },
    { name: "sign", path: "/ui/rsa/sign" },
    { name: "verify", path: "/ui/rsa/verify" },
];

// ── EC Key routes ────────────────────────────────────────────────────────────
const EC_KEY_ROUTES: Route[] = [
    { name: "create", path: "/ui/ec/keys/create" },
    { name: "export", path: "/ui/ec/keys/export" },
    { name: "import", path: "/ui/ec/keys/import" },
    { name: "rekey", path: "/ui/ec/keys/rekey" },
    { name: "activate", path: "/ui/ec/keys/activate" },
    { name: "disable", path: "/ui/ec/keys/disable" },
    { name: "enable", path: "/ui/ec/keys/enable" },
    { name: "revoke", path: "/ui/ec/keys/revoke" },
    { name: "destroy", path: "/ui/ec/keys/destroy" },
    { name: "encrypt", path: "/ui/ec/encrypt" },
    { name: "decrypt", path: "/ui/ec/decrypt" },
    { name: "sign", path: "/ui/ec/sign" },
    { name: "verify", path: "/ui/ec/verify" },
];

// ── PQC Key routes ───────────────────────────────────────────────────────────
const PQC_KEY_ROUTES: Route[] = [
    { name: "create", path: "/ui/pqc/keys/create" },
    { name: "export", path: "/ui/pqc/keys/export" },
    { name: "import", path: "/ui/pqc/keys/import" },
    { name: "rekey", path: "/ui/pqc/keys/rekey" },
    { name: "activate", path: "/ui/pqc/keys/activate" },
    { name: "disable", path: "/ui/pqc/keys/disable" },
    { name: "enable", path: "/ui/pqc/keys/enable" },
    { name: "revoke", path: "/ui/pqc/keys/revoke" },
    { name: "destroy", path: "/ui/pqc/keys/destroy" },
    { name: "encrypt", path: "/ui/pqc/encrypt" },
    { name: "decrypt", path: "/ui/pqc/decrypt" },
    { name: "encapsulate", path: "/ui/pqc/encapsulate" },
    { name: "decapsulate", path: "/ui/pqc/decapsulate" },
    { name: "sign", path: "/ui/pqc/sign" },
    { name: "verify", path: "/ui/pqc/verify" },
];

// ── OpenPGP Key routes ────────────────────────────────────────────────────────
const PGP_ROUTES: Route[] = [
    { name: "create", path: "/ui/pgp/keys/create" },
    { name: "export", path: "/ui/pgp/keys/export" },
    { name: "import", path: "/ui/pgp/keys/import" },
    { name: "revoke", path: "/ui/pgp/keys/revoke" },
    { name: "destroy", path: "/ui/pgp/keys/destroy" },
    { name: "encrypt", path: "/ui/pgp/encrypt" },
    { name: "decrypt", path: "/ui/pgp/decrypt" },
    { name: "sign", path: "/ui/pgp/sign" },
    { name: "verify", path: "/ui/pgp/verify" },
];

// ── Covercrypt Key routes ────────────────────────────────────────────────────
const CC_KEY_ROUTES: Route[] = [
    { name: "create master key pair", path: "/ui/cc/keys/create-master-key-pair" },
    { name: "create user key", path: "/ui/cc/keys/create-user-key" },
    { name: "export", path: "/ui/cc/keys/export" },
    { name: "import", path: "/ui/cc/keys/import" },
    { name: "activate", path: "/ui/cc/keys/activate" },
    { name: "disable", path: "/ui/cc/keys/disable" },
    { name: "enable", path: "/ui/cc/keys/enable" },
    { name: "revoke", path: "/ui/cc/keys/revoke" },
    { name: "destroy", path: "/ui/cc/keys/destroy" },
    { name: "encrypt", path: "/ui/cc/encrypt" },
    { name: "decrypt", path: "/ui/cc/decrypt" },
    { name: "access structure", path: "/ui/cc/access-structure" },
];

// ── Certificate routes ───────────────────────────────────────────────────────
export const CERT_ROUTES: Route[] = [
    { name: "certify", path: "/ui/certificates/certs/certify" },
    { name: "export", path: "/ui/certificates/certs/export" },
    { name: "import", path: "/ui/certificates/certs/import" },
    { name: "activate", path: "/ui/certificates/certs/activate" },
    { name: "revoke", path: "/ui/certificates/certs/revoke" },
    { name: "destroy", path: "/ui/certificates/certs/destroy" },
    { name: "timestamp", path: "/ui/certificates/certs/timestamp" },
    { name: "cms", path: "/ui/certificates/certs/cms" },
    { name: "validate", path: "/ui/certificates/certs/validate" },
    { name: "expiry", path: "/ui/certificates/certs/expiry" },
    { name: "encrypt", path: "/ui/certificates/encrypt" },
    { name: "decrypt", path: "/ui/certificates/decrypt" },
];

// ── Opaque Object routes ─────────────────────────────────────────────────────
const OPAQUE_ROUTES: Route[] = [
    { name: "create", path: "/ui/opaque-object/create" },
    { name: "export", path: "/ui/opaque-object/export" },
    { name: "import", path: "/ui/opaque-object/import" },
    { name: "revoke", path: "/ui/opaque-object/revoke" },
    { name: "destroy", path: "/ui/opaque-object/destroy" },
];

// ── Attributes routes ────────────────────────────────────────────────────────
const ATTRIBUTES_ROUTES: Route[] = [
    { name: "get", path: "/ui/attributes/get" },
    { name: "set", path: "/ui/attributes/set" },
    { name: "modify", path: "/ui/attributes/modify" },
    { name: "delete", path: "/ui/attributes/delete" },
];

// ── Access Rights routes ─────────────────────────────────────────────────────
const ACCESS_RIGHTS_ROUTES: Route[] = [
    { name: "grant", path: "/ui/access-rights/grant" },
    { name: "revoke", path: "/ui/access-rights/revoke" },
    { name: "list", path: "/ui/access-rights/list" },
    // "owned" and "obtained" are read-only list pages with no submit button.
    { name: "owned", path: "/ui/access-rights/owned", locator: "h1" },
    { name: "obtained", path: "/ui/access-rights/obtained", locator: "h1" },
];

// ── Azure BYOK routes ────────────────────────────────────────────────────
export const AZURE_ROUTES: Route[] = [
    { name: "import KEK", path: "/ui/azure/import-kek" },
    { name: "export BYOK", path: "/ui/azure/export-byok" },
];

// ── AWS BYOK routes ───────────────────────────────────────────────────────
export const AWS_ROUTES: Route[] = [
    { name: "import KEK", path: "/ui/aws/import-kek", locator: "button[type='submit']" },
    { name: "export key material", path: "/ui/aws/export-key-material", locator: "button[type='submit']" },
];

// ── Derive Key route ─────────────────────────────────────────────────────
const DERIVE_KEY_ROUTE: Route[] = [{ name: "derive key", path: "/ui/derive-key" }];

// ── Standalone page routes ───────────────────────────────────────────────────
// Google CSE is an info page that shows a heading but has no submit button.
const GOOGLE_CSE_ROUTES: Route[] = [{ name: "Google CSE", path: "/ui/google-cse", locator: "h1" }];

const LOCATE_ROUTES: Route[] = [{ name: "locate", path: "/ui/locate" }];

// ── Archive / Recover ────────────────────────────────────────────────────────
export const ARCHIVE_ROUTES: Route[] = [
    { name: "archive", path: "/ui/archive" },
    { name: "recover", path: "/ui/recover" },
];

// ── Secrets (KV) ─────────────────────────────────────────────────────────────
const KV_ROUTES: Route[] = [{ name: "Secrets (KV)", path: "/ui/kv-secrets" }];

// ── Server Health ────────────────────────────────────────────────────────────
const SERVER_HEALTH_ROUTES: Route[] = [{ name: "Server Health", path: "/ui/server-health" }];

// ── Cryptographic Inventory ──────────────────────────────────────────────────
const INVENTORY_ROUTES: Route[] = [{ name: "Inventory", path: "/ui/inventory" }];

// ── HSM Status ───────────────────────────────────────────────────────────────
const HSM_STATUS_ROUTES: Route[] = [{ name: "HSM Status", path: "/ui/hsm-status" }];

// ── MAC routes ───────────────────────────────────────────────────────────────
const MAC_ROUTES: Route[] = [
    { name: "compute", path: "/ui/mac/compute" },
    { name: "verify", path: "/ui/mac/verify" },
];

// ── FPE routes ───────────────────────────────────────────────────────────────
const FPE_ROUTES: Route[] = [
    { name: "create", path: "/ui/fpe/keys/create" },
    { name: "export", path: "/ui/fpe/keys/export" },
    { name: "import", path: "/ui/fpe/keys/import" },
    { name: "activate", path: "/ui/fpe/keys/activate" },
    { name: "revoke", path: "/ui/fpe/keys/revoke" },
    { name: "destroy", path: "/ui/fpe/keys/destroy" },
    { name: "encrypt", path: "/ui/fpe/encrypt" },
    { name: "decrypt", path: "/ui/fpe/decrypt" },
];

// ── Tokenize / Anonymize routes ───────────────────────────────────────────────
const TOKENIZE_ROUTES: Route[] = [
    { name: "hash", path: "/ui/tokenize/hash" },
    { name: "noise", path: "/ui/tokenize/noise" },
    { name: "word-mask", path: "/ui/tokenize/word-mask" },
    { name: "word-tokenize", path: "/ui/tokenize/word-tokenize" },
    { name: "word-pattern-mask", path: "/ui/tokenize/word-pattern-mask" },
    { name: "aggregate-number", path: "/ui/tokenize/aggregate-number" },
    { name: "aggregate-date", path: "/ui/tokenize/aggregate-date" },
    { name: "scale-number", path: "/ui/tokenize/scale-number" },
];

/**
 * All application routes, grouped by section.
 *
 * Used by `sitemap.spec.ts` to verify every page is reachable and renders its
 * primary action button.
 */
export const ALL_ROUTES: { section: string; routes: Route[] }[] = [
    { section: "Symmetric Keys", routes: SYM_KEY_ROUTES },
    { section: "RSA Keys", routes: RSA_KEY_ROUTES },
    { section: "EC Keys", routes: EC_KEY_ROUTES },
    { section: "PQC Keys", routes: PQC_KEY_ROUTES },
    { section: "OpenPGP", routes: PGP_ROUTES },
    { section: "Covercrypt Keys", routes: CC_KEY_ROUTES },
    { section: "Certificates", routes: CERT_ROUTES },
    { section: "Opaque Objects", routes: OPAQUE_ROUTES },
    { section: "Attributes", routes: ATTRIBUTES_ROUTES },
    { section: "Access Rights", routes: ACCESS_RIGHTS_ROUTES },
    { section: "Azure", routes: AZURE_ROUTES },
    { section: "AWS", routes: AWS_ROUTES },
    { section: "Google CSE", routes: GOOGLE_CSE_ROUTES },
    { section: "Derive Key", routes: DERIVE_KEY_ROUTE },
    { section: "Locate", routes: LOCATE_ROUTES },
    { section: "Archive / Recover", routes: ARCHIVE_ROUTES },
    { section: "Secrets (KV)", routes: KV_ROUTES },
    { section: "Server Health", routes: SERVER_HEALTH_ROUTES },
    { section: "Inventory", routes: INVENTORY_ROUTES },
    { section: "HSM Status", routes: HSM_STATUS_ROUTES },
    { section: "MAC", routes: MAC_ROUTES },
    { section: "FPE", routes: FPE_ROUTES },
    { section: "Anonymize", routes: TOKENIZE_ROUTES },
];
