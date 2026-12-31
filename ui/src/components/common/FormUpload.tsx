import type { UploadProps } from "antd";
import { Upload, message } from "antd";
import type { TFunction } from "i18next";
import React from "react";
import { useTranslation } from "react-i18next";
import { MAX_UPLOAD_SIZE_BYTES, formatFileSize } from "../../utils/utils";

type Props = UploadProps & {
    // Ant Design Form.Item injects `value` by default; Upload doesn't accept it.
    // We intentionally swallow it so it never reaches <Upload /> and triggers warnings.
    value?: unknown;
    /** Maximum file size in bytes. Defaults to MAX_UPLOAD_SIZE_BYTES (30 MB). */
    maxFileSize?: number;
};

function withSizeLimit(
    beforeUpload: UploadProps["beforeUpload"],
    maxFileSize: number,
    t: TFunction,
    onError: (msg: string) => void,
): UploadProps["beforeUpload"] {
    return (file, fileList) => {
        if (file.size > maxFileSize) {
            onError(t("fileTooLarge", { size: formatFileSize(file.size), max: formatFileSize(maxFileSize) }));
            return Upload.LIST_IGNORE;
        }
        if (beforeUpload) {
            return beforeUpload(file, fileList);
        }
        return false;
    };
}

export const FormUpload: React.FC<Props> = (props) => {
    const { t } = useTranslation("common");
    const [messageApi, contextHolder] = message.useMessage();
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { value, maxFileSize = MAX_UPLOAD_SIZE_BYTES, beforeUpload, ...rest } = props;

    return (
        <>
            {contextHolder}
            <Upload {...rest} beforeUpload={withSizeLimit(beforeUpload, maxFileSize, t, (msg) => void messageApi.error(msg))} />
        </>
    );
};

export const FormUploadDragger: React.FC<Props> = (props) => {
    const { t } = useTranslation("common");
    const [messageApi, contextHolder] = message.useMessage();
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { value, maxFileSize = MAX_UPLOAD_SIZE_BYTES, beforeUpload, ...rest } = props;

    return (
        <>
            {contextHolder}
            <Upload.Dragger {...rest} beforeUpload={withSizeLimit(beforeUpload, maxFileSize, t, (msg) => void messageApi.error(msg))} />
        </>
    );
};
