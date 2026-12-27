import { Button, Card, Form, Input, InputNumber, Radio, Select, Space, Tag } from "antd";
import React, { useEffect, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { getNoTTLVRequest, hexToBytes, sendKmipRequest } from "../../utils/utils";
import {
    create_secret_data_ttlv_request,
    derive_key_asymmetric_ttlv_request,
    derive_key_ttlv_request,
    parse_derive_key_asymmetric_ttlv_response,
    parse_derive_key_ttlv_response,
    parse_import_ttlv_response,
} from "../../wasm/pkg";
import { useActionState } from "../../hooks/useActionState";
import KeyIdInput from "../../components/common/KeyIdInput";

const HASHING_ALGORITHMS = [
    { label: "SHA-256", value: "SHA256" },
    { label: "SHA-384", value: "SHA384" },
    { label: "SHA-512", value: "SHA512" },
    { label: "SHA3-256", value: "SHA3256" },
    { label: "SHA3-384", value: "SHA3384" },
    { label: "SHA3-512", value: "SHA3512" },
];

const SYMMETRIC_ALGORITHMS = [
    { label: "AES", value: "Aes" },
    { label: "ChaCha20", value: "Chacha20" },
];

const KEY_LENGTHS = [{ length: 128 }, { length: 192 }, { length: 256 }];
// NIST SP 800-108 in an HSM derives AES keys of these lengths only
const NIST_KEY_LENGTHS = [{ length: 128 }, { length: 256 }];

const HEX_PATTERN = /^[0-9a-fA-F]+$/;
const HEX_BYTES_PATTERN = /^([0-9a-fA-F]{2})*$/;

// Methods the KMS runs in software from the Derivation Data, as `ckms derive-key` names them
const SOFTWARE_METHODS = [
    { value: "NIST800-108-C", testId: "derivation-method-nist800-108-c-software", labelKey: "nist800108cSoftwareMethod", nonFips: false },
    { value: "NIST800-108-F", testId: "derivation-method-nist800-108-f", labelKey: "nist800108fMethod", nonFips: false },
    { value: "NIST800-108-DPI", testId: "derivation-method-nist800-108-dpi", labelKey: "nist800108dpiMethod", nonFips: true },
    { value: "ENCRYPT", testId: "derivation-method-encrypt", labelKey: "encryptMethod", nonFips: true },
    { value: "AWS-SIGV4", testId: "derivation-method-aws-sigv4", labelKey: "awsSigv4Method", nonFips: true },
] as const;
const SP800_108_METHODS: readonly string[] = ["NIST800-108-C", "NIST800-108-F", "NIST800-108-DPI"];

const PRF_OPTIONS = [
    { label: "HMAC", value: "HMAC" },
    { label: "CMAC-AES", value: "CMAC" },
];
const BLOCK_CIPHER_MODES = [
    { label: "CBC", value: "cbc" },
    { label: "ECB", value: "ecb" },
];

interface DeriveKeyFormData {
    sourceType: "key_id" | "password";
    keyId?: string;
    password?: string;
    derivationMethod: "PBKDF2" | "HKDF" | "X25519" | "NIST800-108-C-HSM" | (typeof SOFTWARE_METHODS)[number]["value"];
    salt: string;
    iterationCount: number;
    initializationVector?: string;
    hashingAlgorithm: string;
    // NIST SP 800-108 PRF, ENCRYPT block cipher mode and the KMIP Derivation Data (hex)
    prf: "HMAC" | "CMAC";
    blockCipherMode: "cbc" | "ecb";
    derivationData?: string;
    symmetricAlgorithm: string;
    cryptographicLength: number;
    derivedKeyId?: string;
    // X25519 ECDH (asymmetric) fields
    privateKeyId?: string;
    peerPublicKeyId?: string;
    // NIST SP 800-108 counter mode (derivation inside an HSM) fields
    masterKeyId?: string;
    counter?: number;
    label?: string;
    wrappingKeyId?: string;
}

type ImportResponse = { UniqueIdentifier: string };
type DeriveKeyResponse = { UniqueIdentifier: string };

const DeriveKeyForm: React.FC = () => {
    const [form] = Form.useForm<DeriveKeyFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const { t } = useTranslation("actions");
    const sourceType = Form.useWatch("sourceType", form);
    const derivationMethod = Form.useWatch("derivationMethod", form);
    const isAsymmetric = derivationMethod === "X25519";
    const isNist = derivationMethod === "NIST800-108-C-HSM";
    const isSp800108 = SP800_108_METHODS.includes(derivationMethod);
    const isEncrypt = derivationMethod === "ENCRYPT";
    const usesSalt = derivationMethod === "PBKDF2" || derivationMethod === "HKDF";
    const prf = Form.useWatch("prf", form);
    const blockCipherMode = Form.useWatch("blockCipherMode", form);
    const showIv = derivationMethod === "PBKDF2" || derivationMethod === "NIST800-108-F" || (isEncrypt && blockCipherMode === "cbc");
    const showHashing = usesSalt || (isSp800108 && prf === "HMAC");
    // X25519 ECDH derivation is not supported in FIPS mode: the server rejects
    // `derive_key_asymmetric` with `NotSupported`. Query `/server-info` once to hide/disable
    // the option so users are never directed toward a request that can never succeed.
    // Default to FIPS (option hidden/disabled) until the check succeeds — fail closed,
    // since silently allowing a doomed request is worse than a false-positive hide.
    const [isFips, setIsFips] = useState(true);
    useEffect(() => {
        let cancelled = false;
        const checkFips = async () => {
            try {
                const info = await getNoTTLVRequest("/server-info", serverUrl);
                if (!cancelled) setIsFips(Boolean((info as { fips_mode?: boolean })?.fips_mode));
            } catch {
                // Server info unavailable: stay fail-closed (assume FIPS, option stays hidden/disabled).
                if (!cancelled) setIsFips(true);
            }
        };
        void checkFips();
        return () => {
            cancelled = true;
        };
    }, [serverUrl]);

    // 192 bits is not a NIST SP 800-108 output length
    useEffect(() => {
        if (isNist && form.getFieldValue("cryptographicLength") === 192) form.setFieldValue("cryptographicLength", 256);
    }, [isNist, form]);

    const onFinish = async (values: DeriveKeyFormData) => {
        await execute(async () => {
            if (isAsymmetric) {
                if (!values.privateKeyId) throw new Error(t("deriveKey.privateKeyIdRequired"));
                if (!values.peerPublicKeyId) throw new Error(t("deriveKey.peerPublicKeyIdRequired"));

                const request = derive_key_asymmetric_ttlv_request(
                    values.privateKeyId,
                    values.peerPublicKeyId,
                    values.derivedKeyId || null,
                );

                const resultStr = await sendKmipRequest(request, serverUrl);
                if (resultStr) {
                    const result: DeriveKeyResponse = await parse_derive_key_asymmetric_ttlv_response(resultStr);
                    return t("deriveKey.success", { keyId: result.UniqueIdentifier });
                }
                return;
            }

            if (isNist) {
                if (!values.masterKeyId) throw new Error(t("deriveKey.masterKeyIdRequired"));
                if (values.counter === undefined || values.counter === null) throw new Error(t("deriveKey.counterRequired"));
                if (!values.wrappingKeyId) throw new Error(t("deriveKey.wrappingKeyIdRequired"));

                // No salt, IV or digest with this method: the HSM takes the label and the counter only
                const request = derive_key_ttlv_request(new Uint8Array(), undefined, {
                    base_key_id: values.masterKeyId,
                    derivation_method: "NIST800-108-C",
                    symmetric_algorithm: "Aes",
                    cryptographic_length: values.cryptographicLength,
                    derived_key_id: values.derivedKeyId || null,
                    counter: values.counter,
                    label: values.label || null,
                    wrapping_key_id: values.wrappingKeyId,
                });
                const resultStr = await sendKmipRequest(request, serverUrl);
                if (resultStr) {
                    const result: DeriveKeyResponse = await parse_derive_key_ttlv_response(resultStr);
                    return t("deriveKey.success", { keyId: result.UniqueIdentifier });
                }
                return;
            }

            let baseKeyId: string;

            if (values.sourceType === "password") {
                if (!values.password) {
                    throw new Error(t("deriveKey.passwordRequired"));
                }
                // Import password as a SecretData object, then derive from it
                const importRequest = create_secret_data_ttlv_request("Password", values.password, undefined, [], true, undefined);
                const importStr = await sendKmipRequest(importRequest, serverUrl);
                if (!importStr) throw new Error(t("deriveKey.importPasswordFailed"));
                const importResp: ImportResponse = await parse_import_ttlv_response(importStr);
                baseKeyId = importResp.UniqueIdentifier;
            } else {
                if (!values.keyId) throw new Error(t("deriveKey.keyIdRequired"));
                baseKeyId = values.keyId;
            }

            // Fields of other methods keep their values when hidden: send only what this method shows
            const saltBytes = usesSalt ? hexToBytes(values.salt) : new Uint8Array();
            const ivBytes = showIv && values.initializationVector ? hexToBytes(values.initializationVector) : undefined;

            const request = derive_key_ttlv_request(saltBytes, ivBytes, {
                base_key_id: baseKeyId,
                derivation_method: values.derivationMethod,
                iteration_count: values.iterationCount,
                hashing_algorithm: values.hashingAlgorithm,
                symmetric_algorithm: values.symmetricAlgorithm,
                cryptographic_length: values.cryptographicLength,
                derived_key_id: values.derivedKeyId || null,
                cmac: isSp800108 && values.prf === "CMAC",
                block_cipher_mode: isEncrypt ? values.blockCipherMode : null,
                derivation_data: derivationMethod === "PBKDF2" ? null : hexToBytes(values.derivationData ?? ""),
            });

            const resultStr = await sendKmipRequest(request, serverUrl);
            if (resultStr) {
                const result: DeriveKeyResponse = await parse_derive_key_ttlv_response(resultStr);
                return t("deriveKey.success", { keyId: result.UniqueIdentifier });
            }
        });
    };

    return (
        <div className="rounded-lg p-6 m-4">
            <h1 className="text-2xl font-bold mb-6">{t("deriveKey.title")}</h1>

            <div className="mb-8 space-y-2">
                <p>{t("deriveKey.intro")}</p>
                <ul className="list-disc pl-5 space-y-1">
                    <li>
                        <Trans ns="actions" i18nKey="deriveKey.introKeyId" components={{ strong: <strong />, em: <em /> }} />
                    </li>
                    <li>
                        <Trans ns="actions" i18nKey="deriveKey.introPassword" components={{ strong: <strong /> }} />
                    </li>
                    <li>{t("deriveKey.introSalt")}</li>
                    <li>
                        <Trans ns="actions" i18nKey="deriveKey.introSoftware" components={{ strong: <strong /> }} />
                    </li>
                    <li>
                        <Trans ns="actions" i18nKey="deriveKey.introNist" components={{ strong: <strong /> }} />
                    </li>
                    <li>
                        <Trans ns="actions" i18nKey="deriveKey.introX25519" components={{ strong: <strong /> }} />
                    </li>
                </ul>
            </div>

            <Form
                form={form}
                onFinish={onFinish}
                layout="vertical"
                initialValues={{
                    sourceType: "key_id",
                    derivationMethod: "PBKDF2",
                    iterationCount: 4096,
                    hashingAlgorithm: "SHA256",
                    prf: "HMAC",
                    blockCipherMode: "cbc",
                    symmetricAlgorithm: "Aes",
                    cryptographicLength: 256,
                }}
            >
                <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                    {/* Derivation method */}
                    <Card title={t("deriveKey.methodCard")}>
                        <Form.Item name="derivationMethod" label={t("deriveKey.derivationMethod")}>
                            <Radio.Group>
                                <Radio value="PBKDF2" data-testid="derivation-method-pbkdf2">
                                    PBKDF2
                                </Radio>
                                <Radio value="HKDF" data-testid="derivation-method-hkdf">
                                    HKDF
                                </Radio>
                                {SOFTWARE_METHODS.map((m) => (
                                    <Radio key={m.value} value={m.value} data-testid={m.testId} disabled={m.nonFips && isFips}>
                                        {t(`deriveKey.${m.labelKey}`)}
                                        {m.nonFips && isFips && (
                                            <Tag color="orange" style={{ marginLeft: 8 }}>
                                                {t("deriveKey.nonFipsOnly")}
                                            </Tag>
                                        )}
                                    </Radio>
                                ))}
                                <Radio value="NIST800-108-C-HSM" data-testid="derivation-method-nist800-108-c">
                                    {t("deriveKey.nist800108cMethod")}
                                </Radio>
                                <Radio value="X25519" data-testid="derivation-method-x25519" disabled={isFips}>
                                    {t("deriveKey.x25519Method")}
                                    {isFips && (
                                        <Tag color="orange" style={{ marginLeft: 8 }}>
                                            {t("deriveKey.nonFipsOnly")}
                                        </Tag>
                                    )}
                                </Radio>
                            </Radio.Group>
                        </Form.Item>
                    </Card>

                    {isAsymmetric ? (
                        /* X25519 ECDH key agreement */
                        <Card title={t("deriveKey.x25519Card")}>
                            <p className="mb-4 text-sm text-gray-500 dark:text-gray-400">{t("deriveKey.x25519Intro")}</p>
                            <KeyIdInput
                                form={form}
                                fieldName="privateKeyId"
                                label={t("deriveKey.privateKeyId")}
                                help={t("deriveKey.privateKeyIdHelp")}
                                objectType="PrivateKey"
                                rules={[{ required: true, message: t("deriveKey.pleaseEnterPrivateKeyId") }]}
                                placeholder={t("deriveKey.enterPrivateKeyId")}
                                data-testid="x25519-private-key-id"
                            />

                            <KeyIdInput
                                form={form}
                                fieldName="peerPublicKeyId"
                                label={t("deriveKey.peerPublicKeyId")}
                                help={t("deriveKey.peerPublicKeyIdHelp")}
                                objectType="PublicKey"
                                rules={[{ required: true, message: t("deriveKey.pleaseEnterPeerPublicKeyId") }]}
                                placeholder={t("deriveKey.enterPeerPublicKeyId")}
                                data-testid="x25519-peer-public-key-id"
                            />

                            <Form.Item name="derivedKeyId" label={t("deriveKey.derivedKeyId")} help={t("deriveKey.derivedKeyIdHelp")}>
                                <Input placeholder={t("deriveKey.derivedKeyIdPlaceholder")} data-testid="x25519-derived-key-id" />
                            </Form.Item>
                        </Card>
                    ) : isNist ? (
                        /* NIST SP 800-108 counter mode, derived inside an HSM */
                        <>
                            <Card title={t("deriveKey.nistCard")}>
                                <p className="mb-4 text-sm text-gray-500 dark:text-gray-400">{t("deriveKey.nistIntro")}</p>
                                <KeyIdInput
                                    form={form}
                                    fieldName="masterKeyId"
                                    label={t("deriveKey.masterKeyId")}
                                    help={t("deriveKey.masterKeyIdHelp")}
                                    rules={[{ required: true, message: t("deriveKey.pleaseEnterMasterKeyId") }]}
                                    placeholder={t("deriveKey.enterMasterKeyId")}
                                    data-testid="nist-master-key-id"
                                />

                                <Form.Item
                                    name="counter"
                                    label={t("deriveKey.counter")}
                                    help={t("deriveKey.counterHelp")}
                                    rules={[{ required: true, message: t("deriveKey.pleaseEnterCounter") }]}
                                >
                                    <InputNumber
                                        min={0}
                                        max={4294967295}
                                        precision={0}
                                        style={{ width: "100%" }}
                                        data-testid="nist-counter"
                                    />
                                </Form.Item>

                                <Form.Item
                                    name="label"
                                    label={t("deriveKey.label")}
                                    help={t("deriveKey.labelHelp")}
                                    rules={[
                                        {
                                            validator: (_, value: string) =>
                                                value && (new TextEncoder().encode(value).length > 64 || value.includes("\u0000"))
                                                    ? Promise.reject(new Error(t("deriveKey.labelHelp")))
                                                    : Promise.resolve(),
                                        },
                                    ]}
                                >
                                    <Input placeholder={t("deriveKey.labelPlaceholder")} data-testid="nist-label" />
                                </Form.Item>

                                <KeyIdInput
                                    form={form}
                                    fieldName="wrappingKeyId"
                                    label={t("deriveKey.wrappingKeyId")}
                                    help={t("deriveKey.wrappingKeyIdHelp")}
                                    rules={[{ required: true, message: t("deriveKey.pleaseEnterWrappingKeyId") }]}
                                    placeholder={t("deriveKey.enterWrappingKeyId")}
                                    data-testid="nist-wrapping-key-id"
                                />
                            </Card>

                            <Card title={t("deriveKey.outputCard")}>
                                <Form.Item
                                    name="cryptographicLength"
                                    label={t("deriveKey.keyLength")}
                                    rules={[{ required: true, message: t("deriveKey.pleaseSelectKeyLength") }]}
                                    help={t("deriveKey.keyLengthHelp")}
                                >
                                    <Select
                                        data-testid="key-length-select"
                                        options={NIST_KEY_LENGTHS.map((o) => ({
                                            value: o.length,
                                            label: t("deriveKey.bitsLabel", { length: o.length }),
                                        }))}
                                    />
                                </Form.Item>

                                <Form.Item name="derivedKeyId" label={t("deriveKey.derivedKeyId")} help={t("deriveKey.derivedKeyIdHelp")}>
                                    <Input placeholder={t("deriveKey.derivedKeyIdPlaceholder")} data-testid="nist-derived-key-id" />
                                </Form.Item>
                            </Card>
                        </>
                    ) : (
                        <>
                            {/* Source */}
                            <Card title={t("deriveKey.sourceCard")}>
                                <Form.Item name="sourceType" label={t("deriveKey.sourceType")}>
                                    <Radio.Group>
                                        <Radio value="key_id">{t("deriveKey.existingKeyId")}</Radio>
                                        <Radio value="password">{t("deriveKey.password")}</Radio>
                                    </Radio.Group>
                                </Form.Item>

                                {sourceType === "key_id" && (
                                    <KeyIdInput
                                        form={form}
                                        fieldName="keyId"
                                        label={t("common:keyId")}
                                        help={t("deriveKey.keyIdHelp")}
                                        rules={[{ required: true, message: t("deriveKey.pleaseEnterSourceKeyId") }]}
                                        placeholder={t("deriveKey.enterSourceKeyId")}
                                    />
                                )}

                                {sourceType === "password" && (
                                    <Form.Item
                                        name="password"
                                        label={t("deriveKey.password")}
                                        rules={[{ required: true, message: t("deriveKey.pleaseEnterPassword") }]}
                                        help={t("deriveKey.passwordHelp")}
                                    >
                                        <Input.Password placeholder={t("deriveKey.enterPassword")} />
                                    </Form.Item>
                                )}
                            </Card>

                            {/* Derivation parameters */}
                            <Card title={t("deriveKey.paramsCard")}>
                                {usesSalt && (
                                    <Form.Item
                                        name="salt"
                                        label={t("deriveKey.salt")}
                                        rules={[
                                            { required: true, message: t("deriveKey.pleaseEnterSalt") },
                                            {
                                                pattern: HEX_PATTERN,
                                                message: t("deriveKey.saltHexError"),
                                            },
                                            {
                                                validator: (_, value: string) =>
                                                    value && value.length % 2 !== 0
                                                        ? Promise.reject(new Error(t("deriveKey.saltEvenError")))
                                                        : Promise.resolve(),
                                            },
                                        ]}
                                        help={t("deriveKey.saltHelp")}
                                    >
                                        <Input placeholder={t("deriveKey.saltPlaceholder")} data-testid="salt-input" />
                                    </Form.Item>
                                )}

                                {derivationMethod === "PBKDF2" && (
                                    <Form.Item
                                        name="iterationCount"
                                        label={t("deriveKey.iterationCount")}
                                        help={t("deriveKey.iterationCountHelp")}
                                        rules={[{ required: true, message: t("deriveKey.pleaseEnterIterationCount") }]}
                                    >
                                        <InputNumber min={1} style={{ width: "100%" }} data-testid="iteration-count-input" />
                                    </Form.Item>
                                )}

                                {derivationMethod !== "PBKDF2" && (
                                    <Form.Item
                                        name="derivationData"
                                        label={t("deriveKey.derivationData")}
                                        dependencies={["cryptographicLength"]}
                                        rules={[
                                            { required: derivationMethod !== "HKDF", message: t("deriveKey.pleaseEnterDerivationData") },
                                            { pattern: HEX_BYTES_PATTERN, message: t("deriveKey.derivationDataHexError") },
                                            {
                                                // AES without padding encrypts whole blocks; the key is cut from the ciphertext
                                                validator: (_, value?: string) => {
                                                    const bytes = (value ?? "").length / 2;
                                                    return isEncrypt &&
                                                        value &&
                                                        (bytes % 16 !== 0 || bytes * 8 < form.getFieldValue("cryptographicLength"))
                                                        ? Promise.reject(new Error(t("deriveKey.derivationDataEncryptError")))
                                                        : Promise.resolve();
                                                },
                                            },
                                        ]}
                                        extra={t(
                                            derivationMethod === "HKDF"
                                                ? "deriveKey.derivationDataHkdfHelp"
                                                : isEncrypt
                                                  ? "deriveKey.derivationDataEncryptHelp"
                                                  : derivationMethod === "AWS-SIGV4"
                                                    ? "deriveKey.derivationDataAwsHelp"
                                                    : "deriveKey.derivationDataNistHelp",
                                        )}
                                    >
                                        <Input placeholder={t("deriveKey.derivationDataPlaceholder")} data-testid="derivation-data-input" />
                                    </Form.Item>
                                )}

                                {isSp800108 && (
                                    <Form.Item name="prf" label={t("deriveKey.prf")} help={t("deriveKey.prfHelp")}>
                                        <Select data-testid="prf-select" options={PRF_OPTIONS} />
                                    </Form.Item>
                                )}

                                {isEncrypt && (
                                    <Form.Item
                                        name="blockCipherMode"
                                        label={t("deriveKey.blockCipherMode")}
                                        help={t("deriveKey.blockCipherModeHelp")}
                                    >
                                        <Select data-testid="block-cipher-mode-select" options={BLOCK_CIPHER_MODES} />
                                    </Form.Item>
                                )}

                                {showIv && (
                                    <Form.Item
                                        name="initializationVector"
                                        label={t("deriveKey.initializationVector")}
                                        dependencies={["prf", "hashingAlgorithm"]}
                                        rules={[
                                            {
                                                pattern: HEX_BYTES_PATTERN,
                                                message: t("deriveKey.ivHexError"),
                                            },
                                            {
                                                // Feedback mode: K(0) is empty or one PRF output; ENCRYPT CBC: one AES block
                                                validator: (_, value?: string) => {
                                                    const bytes = (value ?? "").length / 2;
                                                    if (!value || derivationMethod === "PBKDF2") return Promise.resolve();
                                                    if (isEncrypt)
                                                        return bytes === 16
                                                            ? Promise.resolve()
                                                            : Promise.reject(new Error(t("deriveKey.ivLengthError", { bytes: 16 })));
                                                    // The digest size is the last 3 digits of the value: SHA256, SHA3384, …
                                                    const prfBytes =
                                                        form.getFieldValue("prf") === "CMAC"
                                                            ? 16
                                                            : Number(String(form.getFieldValue("hashingAlgorithm")).slice(-3)) / 8;
                                                    return bytes === prfBytes
                                                        ? Promise.resolve()
                                                        : Promise.reject(
                                                              new Error(t("deriveKey.ivFeedbackLengthError", { bytes: prfBytes })),
                                                          );
                                                },
                                            },
                                        ]}
                                        extra={t(
                                            derivationMethod === "NIST800-108-F"
                                                ? "deriveKey.ivFeedbackHelp"
                                                : isEncrypt
                                                  ? "deriveKey.ivEncryptHelp"
                                                  : "deriveKey.ivHelp",
                                        )}
                                    >
                                        <Input placeholder={t("deriveKey.ivPlaceholder")} data-testid="iv-input" />
                                    </Form.Item>
                                )}

                                {showHashing && (
                                    <Form.Item
                                        name="hashingAlgorithm"
                                        label={t("deriveKey.hashingAlgorithm")}
                                        rules={[{ required: true, message: t("deriveKey.pleaseSelectHashingAlgorithm") }]}
                                        help={t("deriveKey.hashingAlgorithmHelp")}
                                    >
                                        <Select
                                            data-testid="hashing-algorithm-select"
                                            // The server's SP 800-108 HMAC PRFs are SHA-1 and SHA-2 only
                                            options={
                                                isSp800108
                                                    ? HASHING_ALGORITHMS.filter((o) => !o.value.startsWith("SHA3"))
                                                    : HASHING_ALGORITHMS
                                            }
                                        />
                                    </Form.Item>
                                )}
                            </Card>

                            {/* Output key specification */}
                            <Card title={t("deriveKey.outputCard")}>
                                <Form.Item
                                    name="symmetricAlgorithm"
                                    label={t("deriveKey.algorithm")}
                                    rules={[{ required: true, message: t("deriveKey.pleaseSelectOutputAlgorithm") }]}
                                    help={t("deriveKey.algorithmHelp")}
                                >
                                    <Select data-testid="symmetric-algorithm-select" options={SYMMETRIC_ALGORITHMS} />
                                </Form.Item>

                                <Form.Item
                                    name="cryptographicLength"
                                    label={t("deriveKey.keyLength")}
                                    rules={[{ required: true, message: t("deriveKey.pleaseSelectKeyLength") }]}
                                    help={t("deriveKey.keyLengthHelp")}
                                >
                                    <Select
                                        data-testid="key-length-select"
                                        options={KEY_LENGTHS.map((o) => ({
                                            value: o.length,
                                            label: t("deriveKey.bitsLabel", { length: o.length }),
                                        }))}
                                    />
                                </Form.Item>

                                <Form.Item name="derivedKeyId" label={t("deriveKey.derivedKeyId")} help={t("deriveKey.derivedKeyIdHelp")}>
                                    <Input placeholder={t("deriveKey.derivedKeyIdPlaceholder")} />
                                </Form.Item>
                            </Card>
                        </>
                    )}

                    <Button type="primary" htmlType="submit" loading={isLoading} data-testid="submit-btn">
                        {t("deriveKey.submit")}
                    </Button>
                </Space>
            </Form>

            {res && (
                <div ref={responseRef} data-testid="response-output" className="mt-6 p-4 rounded-lg bg-gray-100 dark:bg-gray-800 break-all">
                    <pre className="whitespace-pre-wrap text-sm">{res}</pre>
                </div>
            )}
        </div>
    );
};

export default DeriveKeyForm;
