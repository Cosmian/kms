import { Checkbox, Divider, Form, InputNumber } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";

interface RotationPolicyFieldsProps {
    i18nPrefix: "rsaKeysCreate" | "ecKeysCreate" | "symKeysCreate" | "certificateCertify";
    testIdPrefix: "rsa" | "ec" | "sym" | "cert";
    intervalMin?: number;
}

export const RotationPolicyFields: React.FC<RotationPolicyFieldsProps> = ({ i18nPrefix, testIdPrefix, intervalMin = 0 }) => {
    const { t } = useTranslation("actions");
    return (
        <>
            <Divider orientation="left" plain>
                {t(`${i18nPrefix}.rotationPolicy`)}
            </Divider>

            <Form.Item name="enrollKeyset" valuePropName="checked" help={t(`${i18nPrefix}.enrollKeysetHelp`)}>
                <Checkbox data-testid={`${testIdPrefix}-enroll-keyset`}>{t(`${i18nPrefix}.enrollKeyset`)}</Checkbox>
            </Form.Item>

            <Form.Item noStyle shouldUpdate={(prev, curr) => prev.enrollKeyset !== curr.enrollKeyset}>
                {({ getFieldValue }) =>
                    getFieldValue("enrollKeyset") ? (
                        <>
                            <Form.Item
                                name="rotateInterval"
                                label={t(`${i18nPrefix}.rotateInterval`)}
                                help={t(`${i18nPrefix}.rotateIntervalHelp`)}
                            >
                                <InputNumber
                                    className="w-[200px]"
                                    min={intervalMin}
                                    precision={0}
                                    placeholder={t(`${i18nPrefix}.rotateIntervalPlaceholder`)}
                                    data-testid={`${testIdPrefix}-rotation-interval`}
                                />
                            </Form.Item>

                            <Form.Item
                                name="rotateOffset"
                                label={t(`${i18nPrefix}.rotateOffset`)}
                                help={t(`${i18nPrefix}.rotateOffsetHelp`)}
                            >
                                <InputNumber
                                    className="w-[200px]"
                                    min={0}
                                    precision={0}
                                    placeholder={t(`${i18nPrefix}.rotateOffsetPlaceholder`)}
                                    data-testid={`${testIdPrefix}-rotation-offset`}
                                />
                            </Form.Item>
                        </>
                    ) : null
                }
            </Form.Item>
        </>
    );
};
