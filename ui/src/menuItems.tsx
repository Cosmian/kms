import {
    AmazonOutlined,
    ApartmentOutlined,
    AuditOutlined,
    BellOutlined,
    CloudOutlined,
    ContainerOutlined,
    CustomerServiceOutlined,
    DatabaseOutlined,
    ExperimentOutlined,
    EyeInvisibleOutlined,
    FileSearchOutlined,
    ForkOutlined,
    GoogleOutlined,
    InboxOutlined,
    KeyOutlined,
    LockOutlined,
    MedicineBoxOutlined,
    PlusCircleOutlined,
    RollbackOutlined,
    SafetyCertificateOutlined,
    SearchOutlined,
    SolutionOutlined,
    TeamOutlined,
    ThunderboltOutlined,
    ToolOutlined,
    UsbOutlined,
    WindowsOutlined,
} from "@ant-design/icons";
import type { UiFeature, UiFeatures } from "./utils/uiConfig";

export interface MenuItem {
    key: string;
    label: string;
    description?: string;
    icon?: React.ReactNode;
    collapsedlabel?: string;
    children?: MenuItem[];
    component?: React.ComponentType;
    disabled?: boolean;
    /** When true, `label` is displayed as-is (e.g. branding-provided) and never translated. */
    rawLabel?: boolean;
    feature?: UiFeature;
}

// Covercrypt is conditionally shown based on branding.enableCovercrypt

const baseMenu: MenuItem[] = [
    {
        key: "locate",
        label: "Locate",
        icon: <SearchOutlined />,
    },
    {
        key: "create-import",
        label: "Create / Import",
        icon: <PlusCircleOutlined />,
    },
    {
        key: "crypto-studio",
        label: "Crypto Studio",
        icon: <ThunderboltOutlined />,
    },
    {
        key: "archive",
        label: "Archive",
        icon: <ContainerOutlined />,
    },
    {
        key: "recover",
        label: "Recover",
        icon: <RollbackOutlined />,
    },
    {
        key: "sym",
        label: "Symmetric",
        icon: <KeyOutlined />,
        collapsedlabel: "SYM",
        children: [
            {
                key: "sym/keys",
                label: "Keys",
                children: [
                    { key: "sym/keys/create", label: "Create" },
                    { key: "sym/keys/split", label: "Split" },
                    { key: "sym/keys/join", label: "Join" },
                    { key: "sym/keys/export", label: "Export" },
                    { key: "sym/keys/import", label: "Import" },
                    { key: "sym/keys/rekey", label: "Re-Key" },
                    { key: "sym/keys/activate", label: "Activate" },
                    { key: "sym/keys/disable", label: "Disable" },
                    { key: "sym/keys/enable", label: "Enable" },
                    { key: "sym/keys/revoke", label: "Revoke" },
                    { key: "sym/keys/destroy", label: "Destroy" },
                ],
            },
            {
                key: "rotation-policy/sym",
                label: "Rotation Policy",
                children: [
                    { key: "rotation-policy/sym/set", label: "Set Policy" },
                    { key: "rotation-policy/sym/get", label: "Get Policy" },
                ],
            },
            { key: "sym/encrypt", label: "Encrypt" },
            { key: "sym/decrypt", label: "Decrypt" },
            { key: "sym/hash", label: "Hash" },
        ],
    },
    {
        key: "rsa",
        label: "RSA",
        icon: <LockOutlined />,
        collapsedlabel: "RSA",
        children: [
            {
                key: "rsa/keys",
                label: "Keys",
                children: [
                    { key: "rsa/keys/create", label: "Create" },
                    { key: "rsa/keys/export", label: "Export" },
                    { key: "rsa/keys/import", label: "Import" },
                    { key: "rsa/keys/rekey", label: "Re-Key" },
                    { key: "rsa/keys/activate", label: "Activate" },
                    { key: "rsa/keys/disable", label: "Disable" },
                    { key: "rsa/keys/enable", label: "Enable" },
                    { key: "rsa/keys/revoke", label: "Revoke" },
                    { key: "rsa/keys/destroy", label: "Destroy" },
                ],
            },
            {
                key: "rotation-policy/rsa",
                label: "Rotation Policy",
                children: [
                    { key: "rotation-policy/rsa/set", label: "Set Policy" },
                    { key: "rotation-policy/rsa/get", label: "Get Policy" },
                ],
            },
            { key: "rsa/encrypt", label: "Encrypt" },
            { key: "rsa/decrypt", label: "Decrypt" },
            { key: "rsa/sign", label: "Sign" },
            { key: "rsa/verify", label: "Verify" },
        ],
    },
    {
        key: "ec",
        label: "Elliptic Curve",
        icon: <ApartmentOutlined />,
        collapsedlabel: "EC",
        children: [
            {
                key: "ec/keys",
                label: "Keys",
                children: [
                    { key: "ec/keys/create", label: "Create" },
                    { key: "ec/keys/export", label: "Export" },
                    { key: "ec/keys/import", label: "Import" },
                    { key: "ec/keys/rekey", label: "Re-Key" },
                    { key: "ec/keys/activate", label: "Activate" },
                    { key: "ec/keys/disable", label: "Disable" },
                    { key: "ec/keys/enable", label: "Enable" },
                    { key: "ec/keys/revoke", label: "Revoke" },
                    { key: "ec/keys/destroy", label: "Destroy" },
                ],
            },
            {
                key: "rotation-policy/ec",
                label: "Rotation Policy",
                children: [
                    { key: "rotation-policy/ec/set", label: "Set Policy" },
                    { key: "rotation-policy/ec/get", label: "Get Policy" },
                ],
            },
            { key: "ec/encrypt", label: "Encrypt" },
            { key: "ec/decrypt", label: "Decrypt" },
            { key: "ec/sign", label: "Sign" },
            { key: "ec/verify", label: "Verify" },
        ],
    },
    // Covercrypt section is inserted after PQC by getMenuItems()
    {
        key: "pqc",
        label: "__PQC_LABEL__",
        icon: <ExperimentOutlined />,
        collapsedlabel: "PQC",
        children: [
            {
                key: "pqc/keys",
                label: "Keys",
                children: [
                    { key: "pqc/keys/create", label: "Create" },
                    { key: "pqc/keys/export", label: "Export" },
                    { key: "pqc/keys/import", label: "Import" },
                    { key: "pqc/keys/rekey", label: "Re-Key" },
                    { key: "pqc/keys/activate", label: "Activate" },
                    { key: "pqc/keys/disable", label: "Disable" },
                    { key: "pqc/keys/enable", label: "Enable" },
                    { key: "pqc/keys/revoke", label: "Revoke" },
                    { key: "pqc/keys/destroy", label: "Destroy" },
                ],
            },
            {
                key: "rotation-policy/pqc",
                label: "Rotation Policy",
                children: [
                    { key: "rotation-policy/pqc/set", label: "Set Policy" },
                    { key: "rotation-policy/pqc/get", label: "Get Policy" },
                ],
            },
            { key: "pqc/encrypt", label: "Encrypt" },
            { key: "pqc/decrypt", label: "Decrypt" },
            { key: "pqc/encapsulate", label: "Encapsulate" },
            { key: "pqc/decapsulate", label: "Decapsulate" },
            { key: "pqc/sign", label: "Sign" },
            { key: "pqc/verify", label: "Verify" },
        ],
    },
    {
        key: "pgp",
        label: "OpenPGP",
        icon: <KeyOutlined />,
        collapsedlabel: "PGP",
        children: [
            {
                key: "pgp/keys",
                label: "Keys",
                children: [
                    { key: "pgp/keys/create", label: "Create" },
                    { key: "pgp/keys/export", label: "Export" },
                    { key: "pgp/keys/import", label: "Import" },
                    { key: "pgp/keys/revoke", label: "Revoke" },
                    { key: "pgp/keys/destroy", label: "Destroy" },
                ],
            },
            { key: "pgp/encrypt", label: "Encrypt" },
            { key: "pgp/decrypt", label: "Decrypt" },
            { key: "pgp/sign", label: "Sign" },
            { key: "pgp/verify", label: "Verify" },
        ],
    },
    {
        key: "mac",
        label: "MAC",
        icon: <AuditOutlined />,
        collapsedlabel: "MAC",
        children: [
            { key: "mac/compute", label: "Compute" },
            { key: "mac/verify", label: "Verify" },
        ],
    },
    {
        key: "fpe",
        label: "FPE",
        icon: <LockOutlined />,
        collapsedlabel: "FPE",
        children: [
            {
                key: "fpe/keys",
                label: "Keys",
                children: [
                    { key: "fpe/keys/create", label: "Create" },
                    { key: "fpe/keys/export", label: "Export" },
                    { key: "fpe/keys/import", label: "Import" },
                    { key: "fpe/keys/activate", label: "Activate" },
                    { key: "fpe/keys/revoke", label: "Revoke" },
                    { key: "fpe/keys/destroy", label: "Destroy" },
                ],
            },
            { key: "fpe/encrypt", label: "Encrypt" },
            { key: "fpe/decrypt", label: "Decrypt" },
        ],
    },
    {
        key: "tokenize",
        label: "Anonymize",
        icon: <EyeInvisibleOutlined />,
        collapsedlabel: "Anon",
        children: [
            { key: "tokenize/hash", label: "Hash" },
            { key: "tokenize/noise", label: "Add Noise" },
            { key: "tokenize/word-mask", label: "Word Mask" },
            { key: "tokenize/word-tokenize", label: "Word Tokenize" },
            { key: "tokenize/word-pattern-mask", label: "Pattern Mask" },
            { key: "tokenize/aggregate-number", label: "Aggregate Number" },
            { key: "tokenize/aggregate-date", label: "Aggregate Date" },
            { key: "tokenize/scale-number", label: "Scale Number" },
        ],
    },
    {
        key: "sd",
        label: "Secret Data",
        icon: <LockOutlined />,
        collapsedlabel: "SD",
        children: [
            { key: "secret-data/create", label: "Create" },
            { key: "secret-data/export", label: "Export" },
            { key: "secret-data/import", label: "Import" },
            { key: "secret-data/activate", label: "Activate" },
            { key: "secret-data/revoke", label: "Revoke" },
            { key: "secret-data/destroy", label: "Destroy" },
        ],
    },
    {
        key: "opaque-object",
        label: "Opaque Object",
        icon: <InboxOutlined />,
        collapsedlabel: "Opaque",
        children: [
            { key: "opaque-object/create", label: "Create" },
            { key: "opaque-object/export", label: "Export" },
            { key: "opaque-object/import", label: "Import" },
            { key: "opaque-object/revoke", label: "Revoke" },
            { key: "opaque-object/destroy", label: "Destroy" },
        ],
    },
    {
        key: "derive-key",
        label: "Derive Key",
        icon: <ForkOutlined />,
        collapsedlabel: "DRV",
    },
    {
        key: "certificates",
        label: "Certificates",
        icon: <SafetyCertificateOutlined />,
        children: [
            {
                key: "certificates/certs",
                label: "Certs",
                children: [
                    { key: "certificates/certs/certify", label: "Certify" },
                    { key: "certificates/certs/recertify", label: "ReCertify" },
                    { key: "certificates/certs/export", label: "Export" },
                    { key: "certificates/certs/import", label: "Import" },
                    { key: "certificates/certs/activate", label: "Activate" },
                    { key: "certificates/certs/revoke", label: "Revoke" },
                    { key: "certificates/certs/destroy", label: "Destroy" },
                    { key: "certificates/certs/validate", label: "Validate" },
                    { key: "certificates/certs/expiry", label: "Expiry" },
                    { key: "certificates/certs/generate-crl", label: "Download CRL" },
                    { key: "certificates/certs/generate-csr", label: "Generate CSR" },
                    { key: "certificates/certs/timestamp", label: "Timestamp" },
                    { key: "certificates/certs/cms", label: "CMS" },
                ],
            },
            { key: "certificates/encrypt", label: "Encrypt" },
            { key: "certificates/decrypt", label: "Decrypt" },
        ],
    },
    {
        key: "attributes",
        label: "Attributes",
        icon: <ToolOutlined />,
        children: [
            { key: "attributes/get", label: "Get" },
            { key: "attributes/set", label: "Set" },
            { key: "attributes/modify", label: "Modify" },
            { key: "attributes/delete", label: "Delete" },
        ],
    },
    {
        key: "access-rights",
        label: "Access Rights",
        icon: <SolutionOutlined />,
        children: [
            { key: "access-rights/grant", label: "Grant" },
            { key: "access-rights/revoke", label: "Revoke" },
            { key: "access-rights/list", label: "List" },
            { key: "access-rights/owned", label: "Owned" },
            { key: "access-rights/obtained", label: "Obtained" },
            { key: "access-rights/crypto-officer", label: "Crypto Officer", feature: "crypto_officer" },
        ],
    },
    {
        key: "events",
        label: "Events",
        icon: <BellOutlined />,
    },
    {
        key: "inventory",
        label: "Inventory",
        icon: <FileSearchOutlined />,
        collapsedlabel: "CBOM",
    },
    {
        key: "hsm-status",
        feature: "hsm",
        label: "HSM Status",
        icon: <UsbOutlined />,
        collapsedlabel: "HSM",
    },
    {
        key: "server-health",
        label: "Server Health",
        icon: <MedicineBoxOutlined />,
        collapsedlabel: "Health",
    },
    {
        key: "support-bundle",
        feature: "crypto_officer",
        label: "Support Bundle",
        icon: <CustomerServiceOutlined />,
        collapsedlabel: "Support",
    },
    {
        key: "kv-secrets",
        feature: "kv",
        label: "Secrets (KV)",
        icon: <DatabaseOutlined />,
        collapsedlabel: "KV",
    },
    {
        key: "ssh",
        label: "SSH",
        icon: <SafetyCertificateOutlined />,
        children: [
            { key: "ssh/certificate", label: "Certificate" },
            { key: "ssh/ca", label: "CA & Roles" },
        ],
    },
    {
        key: "generate-password",
        label: "Generate Password",
        icon: <LockOutlined />,
        collapsedlabel: "PWD",
    },
    {
        key: "hyperscalers",
        label: "Hyperscalers",
        icon: <CloudOutlined />,
        collapsedlabel: "Cloud",
        children: [
            {
                key: "azure",
                label: "Azure",
                icon: <WindowsOutlined />,
                collapsedlabel: "Azure",
                children: [
                    { key: "azure/import-kek", label: "Import KEK" },
                    { key: "azure/export-byok", label: "Export BYOK" },
                ],
            },
            {
                key: "aws",
                label: "AWS",
                icon: <AmazonOutlined />,
                collapsedlabel: "AWS",
                children: [
                    { key: "aws/import-kek", label: "Import KEK" },
                    { key: "aws/export-key-material", label: "Export key material" },
                ],
            },
            {
                key: "google-cse",
                feature: "google_cse",
                label: "Google CSE",
                icon: <GoogleOutlined />,
                collapsedlabel: "CSE",
            },
        ],
    },
];

const covercryptSection: MenuItem = {
    key: "cc",
    label: "Covercrypt",
    icon: <TeamOutlined />,
    collapsedlabel: "CC",
    children: [
        {
            key: "cc/keys",
            label: "Keys",
            children: [
                { key: "cc/keys/create-master-key-pair", label: "Create Master Key Pair" },
                { key: "cc/keys/create-user-key", label: "Create User Key" },
                { key: "cc/keys/export", label: "Export" },
                { key: "cc/keys/import", label: "Import" },
                { key: "cc/keys/activate", label: "Activate" },
                { key: "cc/keys/disable", label: "Disable" },
                { key: "cc/keys/enable", label: "Enable" },
                { key: "cc/keys/revoke", label: "Revoke" },
                { key: "cc/keys/destroy", label: "Destroy" },
            ],
        },
        { key: "cc/encrypt", label: "Encrypt" },
        { key: "cc/decrypt", label: "Decrypt" },
        { key: "cc/access-structure", label: "Access Structure" },
    ],
};

/**
 * True for the Create / Import entries, which the Sidebar and the quick jump disable
 * when the caller lacks the KMIP Create right.
 */
export function isCreateOrImportItem(item: Pick<MenuItem, "key" | "label">): boolean {
    return (
        item.key === "create-import" ||
        item.key.includes("/create") ||
        item.key.includes("/import") ||
        item.label === "Create" ||
        item.label === "Import"
    );
}

function filterFeatures(menu: MenuItem[], features: UiFeatures | null | undefined): MenuItem[] {
    return menu.flatMap((item) => {
        if (item.feature && (features === null || features?.[item.feature] === false)) return [];
        if (!item.children) return [item];
        const children = filterFeatures(item.children, features);
        return children.length > 0 ? [{ ...item, children }] : [];
    });
}

export function getMenuItems(options?: {
    enableCovercrypt?: boolean;
    pqcLabel?: string;
    isFips?: boolean;
    features?: UiFeatures | null;
}): MenuItem[] {
    const enableCc = options?.enableCovercrypt ?? true;
    const pqcLabel = options?.pqcLabel ?? "PQC";
    const isFips = options?.isFips ?? false;

    let menu = baseMenu.map((item) => {
        // The PQC section label comes from branding (pqcLabel) and must be
        // displayed as-is; Sidebar skips translation for rawLabel items.
        if (item.key === "pqc") return { ...item, label: pqcLabel, rawLabel: true };
        return item;
    });

    // Hide OpenPGP, FPE, and Tokenize/Anonymize in FIPS mode (not available in the FIPS build).
    // MAC (HMAC) and PQC (ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768) are available in FIPS mode and stay visible.
    if (isFips) {
        menu = menu.filter((item) => item.key !== "pgp" && item.key !== "fpe" && item.key !== "tokenize");
    }

    // Insert Covercrypt immediately after PQC so Hyperscalers stays last
    if (enableCc && !isFips) {
        const pqcIndex = menu.findIndex((item) => item.key === "pqc");
        if (pqcIndex !== -1) {
            menu = [...menu.slice(0, pqcIndex + 1), covercryptSection, ...menu.slice(pqcIndex + 1)];
        } else {
            menu = [...menu, covercryptSection];
        }
    }

    return filterFeatures(menu, options?.features);
}
