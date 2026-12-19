# Other PKCS#11 HSMs

Integration of other HSMs is supported on **Linux (x86_64)**.

Even if your HSM is not explicitly listed in this documentation, there is a great chance that it will work, in
particular its PKCS#11 driver API is compatible with that of SofHsmV2.

![Eviden KMS reaches any PKCS#11 HSM through a library renamed libkmshsm.so](diagrams/other_hsms_overview.svg)

## Library setup

The KMS expects the HSM linux PKCS#11 library to be installed at `/lib/libkmshsm.so`.
Rename your HSM library to `libkmshsm.so` if necessary.

## HSM initialization

Before using the HSM with the KMS, follow your documentation to initialize a slot and a user pin/password for that
slot.

## KMS configuration

At least one slot and its corresponding PIN must be configured.
Multiple slots can be used at the same time.

### Configuration via config file

When using the [TOML configuration file](../configuration/server_configuration_file.md#toml-configuration-file), enable HSM support by
setting these parameters:

```toml
hsm_model = "other"
hsm_admin = "<HSM_ADMIN_USERNAME>" # defaults to "admin"
hsm_slot = [0, 0, ] # example [0,4] for slots 0 and 4
hsm_password = ["<password>", "<password>", ] # example ["000000", "444444"] for slots 0 and 4
```

> **_NOTE:_**  `hsm_slot` and `hsm_password` must always be arrays, even if only one slot is used.
>
> The order of the passwords must match the order of the slots in the `hsm_slot` array.
>
> If you want to login with an empty (null) password, use an empty string.
>
> If you do not want to login, use the special password value `<NO_LOGIN>`

### Configuration via command-line

HSM support can also be enabled with command-line arguments:

```shell
--hsm-model "other" \
--hsm-admin "<HSM_ADMIN_USERNAME>"  \
--hsm-slot <number_of_1st_slot> --hsm-password <password_of_1st_slot> \
--hsm-slot <number_of_2and_slot> --hsm-password <password_of_2and_slot>
```

The `hsm-model` parameter is the HSM model. Use `other`.

The `hsm-admin` parameter is the username of the HSM administrator.
The HSM administrator is the only user who can create objects on the HSM via the KMIP `Create` operation
and delegate other operations to other users.

The `hsm-slot` and `hsm-password` parameters are the slot number and user password (PIN) of the HSM slots used by the
KMS.
These options can be repeated to configure multiple slots.

## What the other model provides and assumes

`other` drives the library with the SoftHSM2 capability profile (`SofthsmCapabilityProvider`), plus one change: AES-GCM tries the PKCS#11 v3.0 message API first. It relies only on standard PKCS#11 services:

- secure key storage: token objects created with `CKA_SENSITIVE` and `CKA_EXTRACTABLE` as requested;
- cryptographic operations: the KMS offers AES-GCM, AES-CBC, AES-KW, AES-KWP and RSA-OAEP when the slot lists the mechanism (`C_GetMechanismList`), plus signatures;
- access control: `C_Login` with each slot's `hsm_password` (or `<NO_LOGIN>`), and on the KMS side only `hsm_admin` may create objects through KMIP `Create`.

| Behaviour | `other` assumes | On a library that differs |
|---|---|---|
| `CKM_AES_KEY_WRAP_PAD` (0x210A) | implements RFC 5649 (as SoftHSM2 does); `CKM_AES_KEY_WRAP_KWP` (PKCS#11 v3.0) is preferred when offered | PKCS#11 v2.40 defines 0x210A as PKCS#7-padded AES-KW: a library that implements it so produces wrapped keys that RFC 5649 peers cannot open |
| Empty RSA-OAEP label | passed as a non-NULL pointer of length 0 | a library that requires `NULL` (the PKCS#11 default) rejects RSA-OAEP with an empty label |
| RSA-OAEP `C_WrapKey`/`C_UnwrapKey` of AES keys | not used: refused with `RSA-OAEP key wrapping (CKM_RSA_PKCS_OAEP C_WrapKey/C_UnwrapKey) is not supported by this HSM` | the capability is unused even if the library offers it |
| `CKA_START_DATE`/`CKA_END_DATE` | not read; setting an Activation or Deactivation Date on an HSM key is refused | dates are not kept on the token even if the library supports them |
| AES-GCM | the v3.0 message API is tried first, then classic `C_EncryptInit` (caller IV in non-FIPS builds, HSM-generated IV in FIPS builds) | none: a refusal of the message API is cached and classic GCM is used |
| `C_FindObjects` | 32 objects per call | none |
| `hsm-bound` key distribution | not available | refused with `HSM <prefix> does not support CKA_DERIVE_TEMPLATE/CKA_UNWRAP_TEMPLATE, required for hsm-bound key distribution` (fail closed: the model is not validated) |
| PKCS#11 v3.0 message sign/verify | not used | signatures use `C_SignInit`/`C_VerifyInit` |

A library that differs on any of the first four rows needs its own model: open an issue naming the HSM and its PKCS#11 version. The PKCS#11 behaviours referred to are those of the OASIS PKCS #11 Cryptographic Token Interface Current Mechanisms Specification, versions 2.40 and 3.0.

## Verify with ckms

Once the KMS runs with the configuration above, prove the integration end to end with the `ckms` CLI: create a sensitive AES-256 key in slot 0, encrypt and decrypt a small file with it, then destroy it. Replace `0` with your slot number. The caller must be listed in `hsm_admin` to create and destroy the key (see [HSM admin](hsm_operations.md#hsm-admin)). Your HSM must support AES-GCM; if it does not, the encrypt step fails and only the create and destroy commands apply.

```shell
echo 'ckms HSM check' > verify.txt
ckms sym keys create --sensitive true --algorithm aes --number-of-bits 256 hsm::0::verify
ckms sym encrypt --key-id hsm::0::verify -o verify.enc verify.txt
ckms sym decrypt --key-id hsm::0::verify -o verify.out verify.enc
diff verify.txt verify.out
ckms sym keys destroy --key-id hsm::0::verify
```
