import { DatabaseOutlined } from "@ant-design/icons";
import { Layout, Tooltip } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

interface HsmSlotStatus {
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
    /** Show a visibly fictitious HSM indicator while the guided tour explains where HSMs live on deployments without one. */
    showTourHsmPreview?: boolean;
}

const Footer: React.FC<FooterProps> = ({ version, health, hsmInstances, showTourHsmPreview = false }) => {
    const { t } = useTranslation("layout");
    const instances = hsmInstances ?? [];
    const totalSlots = instances.reduce((sum, inst) => sum + inst.slots.length, 0);
    // /server-info reports configured HSM instances and slots (not live health probes);
    // live HSM health is reported by /health in the adjacent status indicator.
    const hsmLabel = t("footer.hsmSummary", { instances: instances.length, count: totalSlots });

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
        <Layout.Footer className="px-2! py-3! sm:px-6! sm:py-4! text-center text-xs sm:text-sm break-words">
            <p className="m-0">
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
                        <Tooltip title={hsmTooltip} styles={{ root: { maxWidth: "calc(100vw - 24px)" } }}>
                            <Link to="/hsm-status" data-testid="footer-hsm" className="inline-flex items-center gap-1">
                                <DatabaseOutlined aria-hidden="true" />
                                <span>{hsmLabel}</span>
                            </Link>
                        </Tooltip>
                    </>
                )}
                {instances.length === 0 && showTourHsmPreview && (
                    <>
                        <span className="mx-2">|</span>
                        <span
                            data-testid="footer-hsm-preview"
                            className="inline-flex items-center gap-1 rounded border border-dashed border-slate-400 px-1.5 py-0.5 text-xs italic text-slate-500 dark:border-slate-500 dark:text-slate-400"
                        >
                            <DatabaseOutlined aria-hidden="true" />
                            <span>{t("footer.hsmPreview")}</span>
                        </span>
                    </>
                )}
            </p>
        </Layout.Footer>
    );
};

export default Footer;
