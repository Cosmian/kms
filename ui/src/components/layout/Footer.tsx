import { ApiOutlined, DatabaseOutlined } from "@ant-design/icons";
import { Layout, Tooltip } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

export interface HsmSlotStatus {
    slot_id: number;
    accessible: boolean;
}

export interface HsmInstanceStatus {
    prefix: string;
    model: string;
    slots: HsmSlotStatus[];
}

interface FooterProps {
    version: string;
    health?: React.ReactNode;
    hsmInstances?: HsmInstanceStatus[];
}

const hsmMarker = (accessible: number, total: number): string => {
    if (total === 0) return "🟡";
    if (accessible === total) return "🟢";
    if (accessible === 0) return "🔴";
    return "🟡";
};

const Footer: React.FC<FooterProps> = ({ version, health, hsmInstances }) => {
    const { t } = useTranslation("layout");
    const instances = hsmInstances ?? [];
    const totalSlots = instances.reduce((sum, inst) => sum + inst.slots.length, 0);
    const accessibleSlots = instances.reduce((sum, inst) => sum + inst.slots.filter((s) => s.accessible).length, 0);
    const allAccessible = totalSlots > 0 && accessibleSlots === totalSlots;
    const hsmLabel = allAccessible
        ? t("footer.hsmSummary", { instances: instances.length, count: totalSlots })
        : t("footer.hsmSummaryDegraded", { instances: instances.length, accessible: accessibleSlots, total: totalSlots });

    const hsmTooltip =
        instances.length > 0 ? (
            <div className="space-y-0.5 text-xs">
                {instances.map((inst) => {
                    const slotIds = inst.slots.map((s) => s.slot_id).join(", ");
                    return (
                        <div key={inst.prefix}>
                            {inst.prefix}: {inst.model}
                            {slotIds ? ` (${t("header.hsmSlot")} ${slotIds})` : ""}
                        </div>
                    );
                })}
            </div>
        ) : undefined;

    return (
        <Layout.Footer className="text-center">
            <p>
                {t("footer.version", { version })}
                {health && (
                    <>
                        <span className="mx-2">—</span>
                        {health}
                    </>
                )}
                {instances.length > 0 && (
                    <>
                        <span className="mx-2">|</span>
                        <Tooltip title={hsmTooltip}>
                            <Link to="/hsm-status" data-testid="footer-hsm" className="inline-flex items-center gap-1">
                                <DatabaseOutlined aria-hidden="true" />
                                <span aria-hidden="true">{hsmMarker(accessibleSlots, totalSlots)}</span>
                                <span>{hsmLabel}</span>
                            </Link>
                        </Tooltip>
                    </>
                )}
                <span className="mx-2">|</span>
                <a href="/swagger" target="_blank" rel="noopener noreferrer">
                    <ApiOutlined /> {t("footer.apiDocumentation")}
                </a>
            </p>
        </Layout.Footer>
    );
};

export default Footer;
