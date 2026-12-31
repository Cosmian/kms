import { Alert, ConfigProvider, Segmented, Tabs } from "antd";
import React, { useCallback, useMemo } from "react";
import { useTranslation } from "react-i18next";
import { useOutletContext, useSearchParams } from "react-router-dom";
import type { LayoutOutletContext } from "../../components/layout/NonFipsRoute";
import { useBranding } from "../../contexts/useBranding";
import CertificateImportForm from "../Certificates/CertificateImport";
import ECKeyCreateForm from "../EC/ECKeysCreate";
import FpeKeyCreateForm from "../FPE/FpeKeysCreate";
import KeyImportForm from "../Keys/KeysImport";
import SymKeyCreateForm from "../Keys/SymKeysCreate";
import PqcKeysCreateForm from "../PQC/PqcKeysCreate";
import PgpKeyCreateForm from "../Pgp/PgpKeysCreate";
import RsaKeyCreateForm from "../RSA/RsaKeysCreate";

type CreateFamily = "sym" | "rsa" | "ec" | "pqc" | "pgp" | "fpe";
type ImportFamily = "symmetric" | "rsa" | "ec" | "pqc" | "pgp" | "fpe" | "certificate";
type UnifiedTab = "create" | "import";

const CREATE_FAMILIES_FIPS: readonly CreateFamily[] = ["sym", "rsa", "ec", "pqc"];
const CREATE_FAMILIES_NON_FIPS: readonly CreateFamily[] = ["sym", "rsa", "ec", "pqc", "pgp", "fpe"];

const IMPORT_FAMILIES_FIPS: readonly ImportFamily[] = ["symmetric", "rsa", "ec", "pqc", "certificate"];
const IMPORT_FAMILIES_NON_FIPS: readonly ImportFamily[] = ["symmetric", "rsa", "ec", "pqc", "pgp", "fpe", "certificate"];

const CreateImportPage: React.FC = () => {
    const { t } = useTranslation("actions");
    const branding = useBranding();
    const outlet = useOutletContext<LayoutOutletContext | undefined>();
    // Fail closed when outlet context is absent.
    const isFips = outlet?.isFips ?? true;
    const hasCreateAccess = outlet?.hasCreateAccess ?? true;
    const [searchParams, setSearchParams] = useSearchParams();

    const activeTab: UnifiedTab = searchParams.get("tab") === "import" ? "import" : "create";
    const rawFamily = searchParams.get("family");

    const allowedCreate = isFips ? CREATE_FAMILIES_FIPS : CREATE_FAMILIES_NON_FIPS;
    const allowedImport = isFips ? IMPORT_FAMILIES_FIPS : IMPORT_FAMILIES_NON_FIPS;

    const createFamily: CreateFamily =
        rawFamily && (allowedCreate as readonly string[]).includes(rawFamily) ? (rawFamily as CreateFamily) : "sym";

    const importFamily: ImportFamily =
        rawFamily && (allowedImport as readonly string[]).includes(rawFamily)
            ? (rawFamily as ImportFamily)
            : rawFamily === "sym"
              ? "symmetric"
              : "symmetric";

    const updateUrl = useCallback(
        (nextTab: UnifiedTab, nextFamily: string) => {
            const next = new URLSearchParams();
            next.set("tab", nextTab);
            next.set("family", nextFamily);
            setSearchParams(next, { replace: true });
        },
        [setSearchParams],
    );

    const pqcDisplayLabel = branding.pqcLabel && branding.pqcLabel !== "PQC" ? branding.pqcLabel : t("createImport.familyPqc");

    const createOptions = useMemo(
        () => [
            { value: "sym" as const, label: <span data-testid="create-family-sym">{t("createImport.familySym")}</span> },
            { value: "rsa" as const, label: <span data-testid="create-family-rsa">{t("createImport.familyRsa")}</span> },
            { value: "ec" as const, label: <span data-testid="create-family-ec">{t("createImport.familyEc")}</span> },
            { value: "pqc" as const, label: <span data-testid="create-family-pqc">{pqcDisplayLabel}</span> },
            ...(!isFips
                ? [
                      { value: "pgp" as const, label: <span data-testid="create-family-pgp">{t("createImport.familyPgp")}</span> },
                      { value: "fpe" as const, label: <span data-testid="create-family-fpe">{t("createImport.familyFpe")}</span> },
                  ]
                : []),
        ],
        [isFips, pqcDisplayLabel, t],
    );

    const importOptions = useMemo(
        () => [
            { value: "symmetric" as const, label: <span data-testid="import-family-symmetric">{t("createImport.familySym")}</span> },
            { value: "rsa" as const, label: <span data-testid="import-family-rsa">{t("createImport.familyRsa")}</span> },
            { value: "ec" as const, label: <span data-testid="import-family-ec">{t("createImport.familyEc")}</span> },
            { value: "pqc" as const, label: <span data-testid="import-family-pqc">{pqcDisplayLabel}</span> },
            ...(!isFips
                ? [
                      { value: "pgp" as const, label: <span data-testid="import-family-pgp">{t("createImport.familyPgp")}</span> },
                      { value: "fpe" as const, label: <span data-testid="import-family-fpe">{t("createImport.familyFpe")}</span> },
                  ]
                : []),
            {
                value: "certificate" as const,
                label: <span data-testid="import-family-certificate">{t("createImport.familyCertificate")}</span>,
            },
        ],
        [isFips, pqcDisplayLabel, t],
    );

    const handleTabChange = (nextKey: string) => {
        const nextTab: UnifiedTab = nextKey === "import" ? "import" : "create";
        if (nextTab === "import") {
            const mapped = createFamily === "sym" ? "symmetric" : createFamily;
            updateUrl("import", mapped);
        } else {
            const mapped: CreateFamily = importFamily === "symmetric" || importFamily === "certificate" ? "sym" : importFamily;
            updateUrl("create", mapped);
        }
    };

    return (
        <div className="p-2 sm:p-6 [&_.ant-card-body]:max-sm:p-3!" data-testid="create-import-page">
            <h1 className="text-2xl font-bold mb-2">{t("createImport.title")}</h1>
            <p className="text-gray-600 dark:text-gray-400 mb-6 max-w-[72ch]">{t("createImport.subtitle")}</p>

            {!hasCreateAccess && (
                <div className="mb-6" data-testid="create-access-denied-alert">
                    <Alert
                        type="warning"
                        showIcon
                        message={t("createImport.accessDeniedTitle")}
                        description={t("createImport.accessDeniedDescription")}
                    />
                </div>
            )}

            <ConfigProvider componentDisabled={!hasCreateAccess}>
                <Tabs
                    activeKey={activeTab}
                    onChange={handleTabChange}
                    items={[
                        {
                            key: "create",
                            label: <span data-testid="create-import-tab-create">{t("createImport.tabCreate")}</span>,
                            children: (
                                <div className="space-y-5">
                                    <div>
                                        <Segmented
                                            data-testid="create-family-segmented"
                                            className="max-w-full [&_.ant-segmented-group]:flex-wrap"
                                            options={createOptions}
                                            value={createFamily}
                                            onChange={(val) => updateUrl("create", String(val))}
                                        />
                                    </div>
                                    <div>
                                        {createFamily === "sym" && <SymKeyCreateForm embedded />}
                                        {createFamily === "rsa" && <RsaKeyCreateForm embedded />}
                                        {createFamily === "ec" && <ECKeyCreateForm embedded />}
                                        {createFamily === "pqc" && <PqcKeysCreateForm embedded />}
                                        {!isFips && createFamily === "pgp" && <PgpKeyCreateForm embedded />}
                                        {!isFips && createFamily === "fpe" && <FpeKeyCreateForm embedded />}
                                    </div>
                                </div>
                            ),
                        },
                        {
                            key: "import",
                            label: <span data-testid="create-import-tab-import">{t("createImport.tabImport")}</span>,
                            children: (
                                <div className="space-y-5">
                                    <div>
                                        <Segmented
                                            data-testid="import-family-segmented"
                                            className="max-w-full [&_.ant-segmented-group]:flex-wrap"
                                            options={importOptions}
                                            value={importFamily}
                                            onChange={(val) => updateUrl("import", String(val))}
                                        />
                                    </div>
                                    <div>
                                        {importFamily === "certificate" ? (
                                            <CertificateImportForm embedded />
                                        ) : (
                                            <KeyImportForm key={importFamily} key_type={importFamily} embedded />
                                        )}
                                    </div>
                                </div>
                            ),
                        },
                    ]}
                />
            </ConfigProvider>
        </div>
    );
};

export default CreateImportPage;
