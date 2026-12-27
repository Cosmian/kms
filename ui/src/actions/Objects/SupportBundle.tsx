import { Alert, Button, Card } from "antd";
import dayjs from "dayjs";
import React, { useState } from "react";
import { useTranslation } from "react-i18next";
import { useAuth } from "../../contexts/useAuth";
import { downloadFile, getBytesRequest } from "../../utils/utils";

// The server controls the error text rendered below, and i18n does not escape values: render it only as React text.
const SupportBundle: React.FC = () => {
    const [isLoading, setIsLoading] = useState(false);
    const [error, setError] = useState<string | undefined>(undefined);
    const { t } = useTranslation("actions");
    const { serverUrl } = useAuth();

    const download = async () => {
        setError(undefined);
        setIsLoading(true);
        try {
            const data = await getBytesRequest("/support/bundle", serverUrl, 120_000);
            downloadFile(data, `kms-support-bundle-${dayjs().format("YYYYMMDD-HHmmss")}.tar.gz`, "application/gzip");
        } catch (e) {
            setError(e instanceof Error ? e.message : String(e));
        } finally {
            setIsLoading(false);
        }
    };

    return (
        <div className="p-6">
            <h1 className="text-2xl font-bold mb-6">{t("supportBundle.title")}</h1>
            <Card>
                <div className="flex flex-col gap-4">
                    <p>{t("supportBundle.intro")}</p>
                    <ul className="list-disc pl-6">
                        <li>{t("supportBundle.contentsManifest")}</li>
                        <li>{t("supportBundle.contentsConfig")}</li>
                        <li>{t("supportBundle.contentsStatus")}</li>
                        <li>{t("supportBundle.contentsLogs")}</li>
                    </ul>
                    <Alert type="info" showIcon message={t("supportBundle.redactionNotice")} />
                    <Alert type="warning" showIcon message={t("supportBundle.logsNotice")} />
                    {error && (
                        <Alert type="error" showIcon data-testid="support-bundle-error" message={t("supportBundle.error", { error })} />
                    )}
                    <div>
                        <Button type="primary" data-testid="support-bundle-download" loading={isLoading} onClick={download}>
                            {t("supportBundle.download")}
                        </Button>
                    </div>
                </div>
            </Card>
        </div>
    );
};

export default SupportBundle;
