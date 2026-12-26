# The JSON TTLV KMIP API

The easiest way to call the KMIP API is to use the `cosmian` [Command Line Interface](../kms_clients/index.md)
or one of the Eviden [cloudproof libraries](https://github.com/Cosmian) which provide wrapper calls
in the corresponding language.

Without the use of a library, the client must build the JSON TTLV messages from
an [Operation](./operations.md)
as described in the KMIP 2.1 specification, and issue an HTTP POST call to the `/kmip/2_1` endpoint
of the server.

Multiple operations can be sent in a single call using the [`Messages` API](./messages.md) .

The `/kmip` endpoint also accepts JSON TTLV (`Content-Type: application/json`), as KMIP Profiles 2.1 §5.5.1 defines it.
Its responses name tags and enumerations with the Profiles §5.5.1.1 normalized names (`PKCS_12FriendlyName`, `PKCS1V1_5`,
`SHA_256`) and send extension values (`0x80000000`–`0x8FFFFFFF`) as hex (`0x80000001`). This is the default since 5.32.
Rust clients up to 5.31 (including the PKCS#11 provider) post JSON to `/kmip` and cannot decode these names: for them, set
`[kmip] json_spec_names = false` (`--kmip-json-spec-names false`, `KMS_KMIP_JSON_SPEC_NAMES=false`) to restore the server
names. `/kmip/2_1` responses always keep the server names (`PKCS12FriendlyName`, `PKCS1v15`, `SHA256`, `CURVEED25519`). Both
endpoints accept either form in requests. From 5.32, the Rust client sends its message batches to `/kmip/2_1`.
With the normalized names, `/kmip` responses also carry the X.509 Certificate Issuer and X.509 Certificate Subject
Structures (KMIP 2.1 §4.62, §4.63) as `X_509CertificateIssuer` and `X_509CertificateSubject`. `/kmip/2_1` responses, and
`/kmip` responses with `json_spec_names = false`, leave them out: clients up to 5.31 decode these tags as Text Strings.
Requests may also write mask Integers (Cryptographic Usage Mask, Storage Status Mask, Protection Storage Mask) as
`|`-separated mask components, such as `"Encrypt|Decrypt"` or `"CertificateSign|0x0000000C"` (KMIP Profiles 2.1
§5.5.1.6.4).

!!!info  "Easily building JSON TTLV messages"

    Building JSON TTLV messages is a complex task and the easiest way to get started is to use
    the [KMS CLI](../kms_clients/index.md) in `JSON mode` mode to print the corresponding request and response messages.

    The `JSON mode` is activated by passing the `--kms-print-json` flag to the `cosmian` command.
    See the [JSON mode example](#json-mode-example) below.

To send multiple requests in a single call, se the [`Messages` API](./messages.md) .

![JSON TTLV API: clients build KMIP messages and POST them to /kmip/2_1](diagrams/json_ttlv_api_overview.svg)

## Sample JSON TTLV messages

Please refer to the various [operations pages](./operations.md) for sample JSON TTLV messages.

Date-Time values are written as RFC 3339 UTC strings in whole seconds (sub-second precision is dropped), as in the
binary and XML encodings.

## JSON mode example

This creates a (default AES 256) symmetric key which will be tagged with the string `myKey`.

![JSON mode: ckms prints the JSON TTLV Create request and response](diagrams/json_ttlv_api_json-mode.svg)

```bash
ckms --kms-print-json sym keys create --tag myKey
```

The CLI will then show the JSON TTLV requests and response:

```sh
2024-09-13T13:39:20.001395Z  INFO ThreadId(01) cosmian_kms_client::kms_rest_client:  ==>
{
  "tag": "Create",
  "type": "Structure",
  "value": [
    {
      "tag": "ObjectType",
      "type": "Enumeration",
      "value": "SymmetricKey"
    },
    {
      "tag": "Attributes",
      "type": "Structure",
      "value": [
        {
          "tag": "CryptographicAlgorithm",
          "type": "Enumeration",
          "value": "AES"
        },
        {
          "tag": "CryptographicLength",
          "type": "Integer",
          "value": 256
        },
        {
          "tag": "CryptographicUsageMask",
          "type": "Integer",
          "value": 2108
        },
        {
          "tag": "KeyFormatType",
          "type": "Enumeration",
          "value": "TransparentSymmetricKey"
        },
        {
          "tag": "ObjectType",
          "type": "Enumeration",
          "value": "SymmetricKey"
        },
        {
          "tag": "VendorAttributes",
          "type": "Structure",
          "value": [
            {
              "tag": "VendorAttributes",
              "type": "Structure",
              "value": [
                {
                  "tag": "VendorIdentification",
                  "type": "TextString",
                  "value": "cosmian"
                },
                {
                  "tag": "AttributeName",
                  "type": "TextString",
                  "value": "tag"
                },
                {
                  "tag": "AttributeValue",
                  "type": "ByteString",
                  "value": "5B226D794B6579225D"
                }
              ]
            }
          ]
        }
      ]
    }
  ]
}
2024-09-13T13:39:20.018203Z  INFO ThreadId(01) cosmian_kms_client::kms_rest_client <==
{
  "tag": "CreateResponse",
  "type": "Structure",
  "value": [
    {
      "tag": "ObjectType",
      "type": "Enumeration",
      "value": "SymmetricKey"
    },
    {
      "tag": "UniqueIdentifier",
      "type": "TextString",
      "value": "925f2175-0676-4785-b9d9-61fff30771f3"
    }
  ]
}
The symmetric key was successfully generated.
          Unique identifier: 925f2175-0676-4785-b9d9-61fff30771f3

  Tags:
    - myKey
```
