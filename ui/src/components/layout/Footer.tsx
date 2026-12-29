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
}

const Footer: React.FC<FooterProps> = ({ version, health, hsmInstances }) => {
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
                        <Tooltip title={hsmTooltip} styles={{ root: { maxWidth: "none" } }}>
                            <Link to="/hsm-status" data-testid="footer-hsm" className="inline-flex items-center gap-1">
                                <DatabaseOutlined aria-hidden="true" />
                                <span>{hsmLabel}</span>
                            </Link>
                        </Tooltip>
                    </>
                )}
            </p>
        </Layout.Footer>
    );
};

export default Footer;
