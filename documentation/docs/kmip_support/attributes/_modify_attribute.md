# Modify

![ModifyAttribute: read-only and grant checks, then replacement of the value](diagrams/modify_attribute_overview.svg)

## Specification

This operation requests the server to modify an attribute value associated with a Managed Object. The request contains
the Unique Identifier of the Managed Object whose attribute is to be modified, along with the attribute and its new
value. Unlike `SetAttribute`, `ModifyAttribute` is intended to **replace** the value of an existing attribute — it does
not create the attribute if it is absent.

Read-Only attributes SHALL NOT be modified using this operation.

## Implementation

This operation can be applied to all [supported objects](../objects.md).

- The attribute must already exist, else `Attribute_Not_Found`. Exempt: `Name`, `Sensitive`, `Extractable`, `ActivationDate`, `AttributeIndex` and the rotation attributes.
- A Current Attribute is honoured; one that matches no instance returns `Attribute_Instance_Not_Found`.
- Without a Current Attribute, the single `Name` or `ApplicationSpecificInformation` instance is replaced; several instances return `Invalid_Field`; no `Name` adds it.
- Every successful Modify updates the `LastChangeDate`.

### Supported attributes

The following KMIP attributes can be modified:

| Attribute | Notes |
|---|---|
| `ActivationDate` | **Pre-Active objects only.** If the new date ≤ now the object automatically transitions to **Active** (KMIP spec §3.22). |
| `ApplicationSpecificInformation` | Replaces the instance the Current Attribute selects; without one, the single instance (several: `Invalid_Field`). |
| `CryptographicParameters` | Replaces the cryptographic parameters structure. |
| `CryptographicUsageMask` | Replaces the bitmask of allowed cryptographic usages. |
| `DeactivationDate` | Sets or replaces the deactivation date. |
| `Link` | Replaces the linked object identifier for the given link type. |
| `Name` | Replaces the first `Name` entry if one exists, otherwise adds it. |
| `ObjectGroup` | Replaces the object group string. |
| `VendorAttribute` | Replaces a vendor attribute value identified by vendor ID + attribute name. |

### Read-only attributes

The following attributes are **read-only** for `ModifyAttribute` and SHALL NOT be modified. Any attempt returns an
`Attribute_Read_Only` error before the object is touched:

- `UniqueIdentifier`, `ObjectType`, `ShortUniqueIdentifier`, `KeyFormatType`, `KeyValuePresent`, `OpaqueDataType`
- `CryptographicAlgorithm`, `CryptographicDomainParameters`, `CryptographicLength`, `DigitalSignatureAlgorithm`,
  `NISTKeyType`, `Digest`, `RandomNumberGenerator`, `ProtectionStorageMasks`
- `CertificateType`, `CertificateLength`, `CertificateAttributes`, `X509CertificateIdentifier`,
  `X509CertificateSubject`, `X509CertificateIssuer`, and the 24 `Certificate Subject *` / `Certificate Issuer *`
  attributes (`CertificateSubjectCN` ... `CertificateIssuerDNQualifier`)
- `InitialDate`, `LastChangeDate`, `OriginalCreationDate`, `ArchiveDate`, `DestroyDate`, `CompromiseDate`,
  `CompromiseOccurrenceDate`, `Fresh`
- `State` (use Revoke and Destroy to change it)
- `AlwaysSensitive`, `NeverExtractable`
- `RotateGeneration`, `RotateDate`, `RotateLatest`

`NISTKeyType` is set at Create/Register only (KMIP 2.1 §4.34); it is never added, modified or deleted afterwards.
`RotateAutomatic` cannot be added or deleted; it is changed with `SetAttribute` or `ModifyAttribute` (a
deviation from KMIP 2.1 §4.48).

`Sensitive`, `Extractable`, `UsageLimits`, `CryptographicUsageMask`, `ActivationDate`, `DeactivationDate`, `Link`,
`LinkType`, `RotateInterval` and `RevocationReason` can be modified only by the object owner or by a user holding an
explicit `ModifyAttribute` grant. A `Get` grant is not enough: the refusal is `Permission_Denied`.

## Example - Modify the name

```bash
  ckms attributes modify -i my_symmetric_key --name my_new_name
```

=== "Request"

    ```json
    {
      "tag": "ModifyAttribute",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "my_symmetric_key"
        },
        {
          "tag": "NewAttribute",
          "type": "Structure",
          "value": [
            {
              "tag": "Name",
              "type": "Structure",
              "value": [
                { "tag": "NameValue", "type": "TextString", "value": "my_new_name" },
                { "tag": "NameType", "type": "Enumeration", "value": "UninterpretedTextString" }
              ]
            }
          ]
        }
      ]
    }
    ```

=== "Response"

    ```json
    {
      "tag": "ModifyAttributeResponse",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "my_symmetric_key"
        }
      ]
    }
    ```

## Example - Modify the activation date on a Pre-Active key

`ActivationDate` can only be modified on **Pre-Active** objects. Setting a date that is in the past or equal to the
current time will automatically transition the object to the **Active** state.

```bash
  ckms attributes modify -i my_preactive_key --activation-date 1773571883
```

Both `--activation-date` and `--deactivation-date` take Unix time in **seconds** (UTC). Once the deactivation date has
passed, the object becomes **Deactivated** and can no longer be used to protect data.

Keys stored in an HSM (`hsm::…`) are always **Active** and the HSM keeps no KMIP validity dates: setting, adding or
modifying an Activation or Deactivation Date on them is refused with `Feature_Not_Supported` instead of being silently
ignored.

=== "Request"

    ```json
    {
      "tag": "ModifyAttribute",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "my_preactive_key"
        },
        {
          "tag": "NewAttribute",
          "type": "Structure",
          "value": [
            {
              "tag": "ActivationDate",
              "type": "DateTime",
              "value": "2026-03-15T10:11:23+00:00"
            }
          ]
        }
      ]
    }
    ```

=== "Response"

    ```json
    {
      "tag": "ModifyAttributeResponse",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "my_preactive_key"
        }
      ]
    }
    ```

## Example - Read-only attribute rejection

Attempting to modify a read-only attribute such as `State` will return an `Attribute_Read_Only` error:

=== "Request"

    ```json
    {
      "tag": "ModifyAttribute",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "my_symmetric_key"
        },
        {
          "tag": "NewAttribute",
          "type": "Structure",
          "value": [
            {
              "tag": "State",
              "type": "Enumeration",
              "value": "Active"
            }
          ]
        }
      ]
    }
    ```

=== "Response"

    ```json
    {
      "tag": "ResponseMessage",
      "type": "Structure",
      "value": [
        {
          "tag": "ResponseHeader",
          "type": "Structure",
          "value": [
            {
              "tag": "ProtocolVersion",
              "type": "Structure",
              "value": [
                { "tag": "ProtocolVersionMajor", "type": "Integer", "value": 2 },
                { "tag": "ProtocolVersionMinor", "type": "Integer", "value": 1 }
              ]
            },
            { "tag": "TimeStamp", "type": "DateTime", "value": "2026-03-15T10:11:23+00:00" },
            { "tag": "BatchCount", "type": "Integer", "value": 1 }
          ]
        },
        {
          "tag": "BatchItem",
          "type": "Structure",
          "value": [
            { "tag": "Operation", "type": "Enumeration", "value": "ModifyAttribute" },
            { "tag": "ResultStatus", "type": "Enumeration", "value": "OperationFailed" },
            { "tag": "ResultReason", "type": "Enumeration", "value": "Attribute_Read_Only" },
            { "tag": "ResultMessage", "type": "TextString", "value": "DENIED: this attribute is read-only and cannot be modified by a client" }
          ]
        }
      ]
    }
    ```
