import { CheckCircleFilled, DatabaseOutlined } from "@ant-design/icons";
import { Select } from "antd";
import React, { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { useBranding } from "../../contexts/useBranding";
import { DOCS_BASE_URL } from "../../utils/utils";

interface HsmSlotStatus {
    slot_id: number;
    accessible: boolean;
}

interface HsmInstanceStatus {
    prefix: string;
    model: string;
    slots: HsmSlotStatus[];
}

export interface ServerInfo {
    version: string;
    fips_mode: boolean;
    hsm_instances: HsmInstanceStatus[];
    default_username: string;
}

type HeaderProps = {
    isDarkMode: boolean;
    serverInfo?: ServerInfo | null;
};

const Header: React.FC<HeaderProps> = ({ isDarkMode, serverInfo }) => {
    const branding = useBranding();
    const { t } = useTranslation("layout");
    const logoUrl = isDarkMode ? branding.logoDarkUrl : branding.logoLightUrl;

    const hsmInstances = serverInfo?.hsm_instances;
    const instances = useMemo(() => hsmInstances ?? [], [hsmInstances]);
    const [selectedPrefix, setSelectedPrefix] = useState<string | undefined>(undefined);

    // Initialise selection once serverInfo arrives (it's null on first render).
    useEffect(() => {
        if (instances.length > 0 && selectedPrefix === undefined) {
            setSelectedPrefix(instances[0].prefix);
        }
    }, [instances, selectedPrefix]);

    // Compute label strings to derive a proper minWidth for the Select trigger.
    const hsmLabelTexts = instances.map((inst) => {
        const slotIds = inst.slots.map((s) => s.slot_id).join(", ");
        return `${inst.prefix}: ${inst.model}${slotIds ? ` (${t("header.hsmSlot")} ${slotIds})` : ""}`;
    });
    const longestLabel = hsmLabelTexts.reduce((max, s) => (s.length > max.length ? s : max), "");
    // Approx 8 px per character + 64 px for icon/padding/suffix.
    const hsmSelectWidth = Math.max(160, longestLabel.length * 8 + 64);
    const hsmOptions = instances.map((inst, idx) => ({
        value: inst.prefix,
        label: (
            <span className="flex items-center gap-1">
                <DatabaseOutlined />
                <span>{hsmLabelTexts[idx]}</span>
            </span>
        ),
    }));

    return (
        <div className="flex shrink-0 items-center h-full">
            {logoUrl && (
                <a href={DOCS_BASE_URL} target="_blank" rel="noreferrer" className="flex shrink-0 items-center">
                    <img
                        src={logoUrl}
                        alt={branding.logoAlt}
                        className="h-14 transition-opacity duration-300 hover:opacity-80 wide:h-16 wide:mr-4"
                    />
                </a>
            )}
            {/* Compact brand "logo | KMS" up to the `wide` breakpoint, the full product name beyond it. */}
            <h1 className="m-0 flex items-center text-xl font-bold">
                <span className="wide:hidden flex items-center" data-testid="header-title-short">
                    <span aria-hidden="true" className="mx-4 inline-block h-6 w-px bg-current opacity-25" />
                    {t("header.shortTitle")}
                </span>
                <span className="hidden wide:inline pl-10" data-testid="header-title-full">
                    {branding.logoAlt}
                </span>
            </h1>
            {instances.length > 0 && (
                <div className="ml-6 flex items-center gap-2">
                    <Select
                        value={selectedPrefix}
                        onChange={setSelectedPrefix}
                        options={hsmOptions}
                        style={{ minWidth: hsmSelectWidth }}
                        size="small"
                        variant="borderless"
                        suffixIcon={<CheckCircleFilled style={{ color: "#52c41a" }} />}
                        popupMatchSelectWidth={false}
                    />
                </div>
            )}
        </div>
    );
};

export default Header;
