/**
 * KeyIdInput — a reusable Input + "Search Objects" LocateButton pair.
 *
 * Renders a flex row containing:
 *   - An `<Input>` (takes the remaining width)
 *   - A `<LocateButton>` that pre-filters by `objectType` and writes the
 *     selected UID into the form field identified by `fieldName`.
 *
 * Drop-in replacement for the common pattern:
 * ```tsx
 * <Form.Item name="keyId" label={t("common:keyId")} help="...">
 *     <Input placeholder={t("common:enterKeyId")} />
 * </Form.Item>
 * ```
 * ↓ becomes:
 * ```tsx
 * <KeyIdInput form={form} fieldName="keyId" label={t("common:keyId")} help="..." objectType="SymmetricKey" />
 * ```
 */
import { Form, FormInstance, Input } from "antd";
import React, { useEffect } from "react";
import { useTranslation } from "react-i18next";
import { useLocation } from "react-router-dom";
import LocateButton from "./LocateButton";

export interface KeyIdRowProps {
    /** The Ant Design form instance (from `Form.useForm()`). */
    form: FormInstance;
    /** The `name` of the form field that stores the UID. */
    fieldName: string;
    /** Input placeholder text. */
    placeholder?: string;
    /** KMIP ObjectType to pre-filter the Locate search (e.g. "SymmetricKey", "PublicKey"). Omit to show all types. */
    objectType?: string;
    /** AntD Form validation rules forwarded to the inner Form.Item. */
    rules?: React.ComponentProps<typeof Form.Item>["rules"];
    /** Whether the text input is disabled. */
    disabled?: boolean;
    /** HTML data-testid for the text input. */
    "data-testid"?: string;
}

interface KeyIdInputProps extends KeyIdRowProps {
    /** Label displayed above the input. */
    label: React.ReactNode;
    /** Optional help/hint text shown below the input. */
    help?: React.ReactNode;
}

/**
 * Shared responsive Input + "Search Objects" LocateButton row used by KeyIdInput and
 * conditional Form.Item render-prop fields so narrow viewports wrap cleanly instead of
 * shrinking the ID input.
 */
export const KeyIdRow: React.FC<KeyIdRowProps> = ({
    form,
    fieldName,
    placeholder,
    objectType,
    rules,
    disabled,
    "data-testid": dataTestId,
}) => {
    const { t } = useTranslation("common");
    const location = useLocation();
    const stateUid = (location.state as { uid?: unknown } | null)?.uid;

    useEffect(() => {
        if (typeof stateUid === "string" && stateUid.trim() && !form.getFieldValue(fieldName)) {
            form.setFieldValue(fieldName, stateUid);
        }
    }, [fieldName, form, stateUid]);

    return (
        <div className="flex flex-wrap items-center gap-2">
            <Form.Item noStyle name={fieldName} rules={rules}>
                <Input
                    placeholder={placeholder ?? t("enterKeyId")}
                    disabled={disabled}
                    className="min-w-0 flex-1 basis-40"
                    data-testid={dataTestId}
                />
            </Form.Item>
            <LocateButton objectType={objectType} onSelect={(uid) => form.setFieldValue(fieldName, uid)} />
        </div>
    );
};

/**
 * KeyIdInput renders an Input field and a "Search Objects" button side by side.
 * Selecting an object in the search modal writes its UID into the form field.
 */
const KeyIdInput: React.FC<KeyIdInputProps> = ({ label, help, ...rowProps }) => (
    <Form.Item label={label} help={help}>
        <KeyIdRow {...rowProps} />
    </Form.Item>
);

export default KeyIdInput;
