# Certify

![Certify: five request forms, signer selection and the stored certificate](diagrams/certify_overview.svg)

## Specifications

This request is used to generate a Certificate object for a public key. This request supports the
certification of a new
public key, as well as the certification of a public key that has already been certified (i.e.,
certificate update).
Only a single certificate SHALL be requested at a time.

The Certificate Request object MAY be omitted, in which case the public key for which a Certificate
object is generated
SHALL be specified by its Unique Identifier only. If the Certificate Request Type and the
Certificate Request objects
are omitted from the request, then the Certificate Type SHALL be specified using the Attributes
object.

The Certificate Request is passed as a Byte String, which allows multiple certificate request types
for X.509
certificates (e.g., PKCS#10, PEM, etc.) to be submitted to the server.

The generated Certificate object whose Unique Identifier is returned MAY be obtained by the client
via a Get operation
in the same batch, using the ID Placeholder mechanism.

For the public key, the server SHALL create a Link attribute of Link Type Certificate pointing to
the generated
certificate. For the generated certificate, the server SHALL create a Link attribute of Link Type
Public Key pointing to
the Public Key.

The server SHALL copy the Unique Identifier of the generated certificate returned by this operation
into the ID
Placeholder variable.

If the information in the Certificate Request conflicts with the attributes specified in the
Attributes, then the
information in the Certificate Request takes precedence.

## Implementation

The KMIP specification leaves several aspects of `Certify` open. In particular, it does not define:

- how the signer is selected, and whether self-signing is allowed
- how the X.509 certificate extensions (e.g. `basicConstraints`, `keyUsage`) are provided
- how the subject name is provided when neither a CSR nor an existing certificate is given

Eviden KMS fills these gaps with the conventions below, and offers 4 ways to generate a
certificate:

1. Providing a Certificate Signing Request (CSR)
2. Providing a public key id to certify as well as a subject name
3. Providing an existing certificate id to re-certify
4. Generating a keypair then signing the public key to generate a certificate
   specifying a subject name and an algorithm

A managed Certificate Request object cannot be used: Register and Import refuse to store one.

The certificate starts `Pre-Active` unless the Activation Date of the request has passed.
A Certificate Request Value requires a Certificate Request Type, otherwise the server returns `Invalid_Field`.
An issuer private key that is not `Active` returns `Invalid_Field`.
Other object types return `Invalid_Object_Type`.
A request that breaches the server constraints returns `Constraint_Violation`.

The signer is specified by providing an issuer private key id
and/or an issuer certificate via the Links in the attributes of the request. If only
one of this parameter is specified, the other one will be inferred
from the links of the cryptographic object behind the provided parameter.

The subject name of a certificate built from a public key comes from the request Attributes, given
either as the standard `Certificate Subject *` attributes (KMIP 2.1 §4.6, e.g. `CertificateSubjectCN`,
`CertificateSubjectO`, `CertificateSubjectC`) or as the Cosmian `CertificateAttributes` structure, or
both. The two are merged; the same item with two different values returns `Invalid_Field`. With a
CSR, the CSR subject wins and the subject attributes of the request are ignored.

Get Attributes of a certificate returns, when they are not stored, the values the server derives
from the certificate: `X509CertificateIdentifier` (issuer DER + serial number),
`DigitalSignatureAlgorithm`, the `Certificate Subject *` / `Certificate Issuer *` items, and
`X509CertificateIssuer` / `X509CertificateSubject` as KMIP 2.1 §4.62 / §4.63 Structures (DER
Distinguished Name, empty for an empty subject, and the DER `GeneralName` of each Alternative Name). The two Structures are returned over
binary TTLV only: the JSON endpoints `/kmip/2_1` (used by `ckms` and the Web UI) and `/kmip` leave
them out, because earlier clients decode these tags as Text Strings.

Register, Import and Certify store these values, except the two Structures (KMIP 2.1 §4.6:
"Initially set by: Server"). On Register and Certify the server derives them from the certificate
and ignores values supplied in the request. Import keeps supplied values (§6.1.25), and derives
only the missing ones; the CA certificates of an imported PKCS#12 always take theirs from
themselves.

If no signer is provided, a public key, key pair or certificate is self-signed.
A CSR cannot be self-signed by the server: it is signed by the issuer named in the request, or by
the server default CA described below.

When re-certifying a certificate, if no certificate unique identifier is provided,
the original certificate id will be used and the original certificate will
be replaced by the new one. In all other cases, a random certificate id
will be generated.

### Default issuer for certificate requests

KMIP 2.1 §6.1.6 does not require a Certify request to name its issuer. When a request carries a
PKCS#10 CSR and its Attributes hold neither a `CertificateLink` nor a `PrivateKeyLink`, the server
signs it with the CA certificate named by `certify_default_ca_uid`:

```toml
[kmip]
certify_default_ca_uid = "default-ca"
```

The same setting is available as `--kmip-certify-default-ca-uid` and
`KMS_KMIP_CERTIFY_DEFAULT_CA_UID`. The value is the unique identifier of a certificate; its private
key is found from the certificate links, as for an explicit `CertificateLink`. The CA may be created
after the server starts. An empty value, or a value with leading or trailing whitespace, is refused
at startup.

The default CA goes through the same checks as an explicit `CertificateLink` to it:

- the requester needs the `certify` right on the CA certificate and on its private key. Grant it
  per user, or to the wildcard user `*` to let every user get certificates from it:
  `ckms access-rights grant '*' -i <certificate id> certify` and the same for the private key id.
  Without it, the request fails with `Object_Not_Found`, whether or not the CA exists;
- the CA private key must be Active (KMIP 2.1 §4.57);
- the KMIP algorithm policy and the `[issuer_profiles]` issuance profile bound to the CA apply.

An explicit issuer link in the request always wins over the default. Without the setting, a CSR
without issuer link is refused with `Feature_Not_Supported`. Public keys, key pairs and certificates
certified without issuer are still self-signed, whether or not the setting is present.

## Post-quantum (PQC) certificates

The Eviden KMS generates fully standards-compliant X.509 v3 certificates for all
NIST-standardized post-quantum algorithms:

- **ML-DSA** (CRYSTALS-Dilithium) — [RFC 9881](https://www.rfc-editor.org/info/rfc9881):
  self-signed or CA-signed; the KMS automatically adds a critical `keyUsage` extension
  with `digitalSignature`.
- **SLH-DSA** (SPHINCS+) — draft-ietf-lamps-x509-slh-dsa:
  self-signed or CA-signed; same `digitalSignature` key usage.
- **ML-KEM** (CRYSTALS-Kyber) — [RFC 9935](https://www.rfc-editor.org/info/rfc9935):
  **always CA-issued** (ML-KEM cannot self-sign); the KMS automatically adds a critical
  `keyUsage` extension with `keyEncipherment` only.

See [Post-Quantum X.509 Certificates](../use_cases/pki.md) for
detailed usage instructions, OID tables, CLI examples, and cross-algorithm PKI guidance.

## Supply X509 extensions (optional)

The KMIP specification does not define how to provide X.509 extensions. Eviden KMS reads them from
a vendor attribute of the `Certify` request, and the [KMS CLI](../kms_clients/index.md) fills it for you.

The `--certificate-extensions` arg (short version `-e`) expects a path to a configuration file
written in `ini` format (roughly the same format
as [OpenSSL X509 v3 cert extension cnf format](https://www.openssl.org/docs/man1.1.1/man5/x509v3_config.html)).

The extensions may be part of a paragraph called `v3_ca`.

Example of a configuration file containing `v3_ca` parag describing extensions to add:

```ini
[v3_ca]
basicConstraints=critical,CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=emailProtection
crlDistributionPoints=URI:http://cse.example.com/crl.pem
```

These extensions are embedded in the `Certify` request within the vendor attributes. This is a KMIP vendor attribute because KMIP 2.1 `Certify` has no field for an X.509 extension file or a requested validity; see [Vendor Attributes](vendor_attributes.md).

| KMIP version | Attribute | Value |
|---|---|---|
| 2.1 | Vendor Attribute, `VendorIdentification` = `cosmian`, `AttributeName` = `x509-extension` | the extension file content, as a `ByteString` |
| 1.4 | Custom Attribute named `y-cosmian::x509-extension` (server-defined `y-` name, KMIP 1.4 §3.39) | the extension file content, as a `TextString` (a `ByteString` is also accepted) |

`cosmian` is the default vendor identification of the server.

Example of the corresponding [KMS CLI](../kms_clients/index.md) command:

```shell
ckms certificates certify \
  -r my_cert.csr -k 854d7914-3b1d-461a-a2dd-7aad27043b56 -d 365 -t "MyCert" \
  -e /some/path/to/ext.cnf
```

## KMIP 1.4 Certify

`Certify` is also accepted on KMIP 1.4 connections (for example from `ovh/kmip-go` clients).
The Certificate Request (tag `CertificateRequest`, 0x420018) and its Certificate Request Type are
optional, as in the specification, and the Unique Identifier may be omitted for a CSR. The issuer
private key is given as a `PrivateKeyLink` in the Template Attribute, and the extensions in the
custom attribute above. The subject name is taken from the CSR (the flow covered by the
integration tests); the KMIP 2.1 `CertificateAttributes` structure has no KMIP 1.4 counterpart.

## Example - PKCS#10 Certificate Signing Request

Certify a PKCS#10 Certificate Signing Request (CSR) with the issuer private key unique identifier
`854d7914-3b1d-461a-a2dd-7aad27043b56`, and set the certificate requested validity to 365 days and
the tag to `MyCert`.

![Certify a CSR: ckms request and certificate creation](diagrams/certify_csr-request.svg)

The corresponding [KMS CLI](../kms_clients/index.md) command is:

```shell
ckms certificates certify -r my_cert.csr -k 854d7914-3b1d-461a-a2dd-7aad27043b56 -d 365 -t "MyCert"
```

Note: the [KMS CLI](../kms_clients/index.md)ent converts the CSR from PEM TO DER before creating the JSON TTLV and sending
it to the
server.

=== "Request"

    ```json
    {
      "tag": "Certify",
      "type": "Structure",
      "value": [
        {
          "tag": "CertificateRequestType",
          "type": "Enumeration",
          "value": "PEM"
        },
        {
          "tag": "CertificateRequestValue",
          "type": "ByteString",
          "value": "2D2D2D2D2D424547494E20434552544946494341544520524551554553542D2D2D2D2D0A4D494944704443434167774341514177587A454C4D416B474131554542684D43526C49784444414B42674E564241674D41306C6B526A454F4D417747413155450A427777465547467961584D784544414F42674E5642416F4D42304E7663323170595734784444414B42674E564241734D4131496D524445534D424147413155450A4177774A5647567A6443424D5A57466D4D4949426F6A414E42676B71686B6947397730424151454641414F43415938414D49494269674B4341594541773045470A575355754F4E59526C5A3077506139524A7057416C577351515A5050675350786E354D5777464E4F383671676856666378314C387169515079315147687172320A764F766D577A366D752F59772F5663366E44644744694B54555564537341305167566474643770366B71317341393071364C30416E63384D384D46392F6F536F0A7145642F6C4F436774744F6D55667842566C314B6D7146434146464854786E4B5737387954332F3438386B57373952516B6D41367733416246377361787639500A706843365A634F76514F6836644D42326E4E6C574C67537670312B3948674455635956394D53575A6D2B376C524F5468552B41676433363364355A57574F41470A495659544E5A2F6E746B69705270717251352B7356694863752F4E4F544D757733524C632F575347736D6A594E57616465304C6D2F58685032684D67416D6F350A306474792B36307970437342573269504A6652755152743342644249632B3971637946326176786C457431414446556A49726B305353516F39774A45313953440A68534A414A33782B4D31466C6D4C2B34464832726E69777555615A6F6844506938567542367A634430747732524F664471586A2F5A4B356C7A4A6D745A6B53790A5636704B54485035737558372B6A3848324A35554A496F46487A44484764674E315A724C3570773563305A6D65634B516D5756796F394854614B364641674D420A414147674144414E42676B71686B6947397730424151734641414F4341594541594236615738625549306361466443356939334F376542345530535A414745740A612F546B5133486C764456364F2B327A64735042304F4672385262355171784134776A3843536579466C7A775666497172756A48457831557150706E2B7932720A4C6C397236754C7257725A753568664C767749752B774C6A617644425662354E2B7159536548357643334A582B4652385A64787A6B5754776465464C6F4273340A434749456D46494D2F2B666E79676E6B4C455254566B6738337339534B44736838316772755438302F6135365649636D656E373470584830514641615368766F0A7A52486F7670766A5631735A416265595365796B69564E53497179734166594A33327168744173366E5367796751637A546773756A4F746C63776653432B71550A497A4D623932325A654B5445427A7A3859326351394D6245714850787276664B5A675A4A43306B57342F482B736F2B5659776A684956337048705842527944640A6359637275732B434D335A416A456439585A6C39466D37454555736E346D7459486F497541394167756949425152596B473469726863524E5449377A36755A2B0A77544E724D792B47646B436B5271424256714146374E3473696931356E334E716A3535637257452F642F38316B574E36495943504448586C4F38756B4A6E4B750A30524E6A4B52656551624377596B72464C7A4F5A677342674E6C626E364263470A2D2D2D2D2D454E4420434552544946494341544520524551554553542D2D2D2D2D0A"
        },
        {
          "tag": "Attributes",
          "type": "Structure",
          "value": [
            {
              "tag": "Link",
              "type": "Structure",
              "value": [
                {
                  "tag": "Link",
                  "type": "Structure",
                  "value": [
                    {
                      "tag": "LinkType",
                      "type": "Enumeration",
                      "value": "PrivateKeyLink"
                    },
                    {
                      "tag": "LinkedObjectIdentifier",
                      "type": "TextString",
                      "value": "854d7914-3b1d-461a-a2dd-7aad27043b56"
                    }
                  ]
                }
              ]
            },
            {
              "tag": "ObjectType",
              "type": "Enumeration",
              "value": "Certificate"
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
                      "value": "requested_validity_days"
                    },
                    {
                      "tag": "AttributeValue",
                      "type": "ByteString",
                      "value": "333635"
                    }
                  ]
                },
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
                      "value": "5B224D7943657274225D"
                    }
                  ]
                }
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
      "tag": "CertifyResponse",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "b7225902-a035-45e6-a3d2-fa65c0ca7af1"
        }
      ]
    }
    ```

## Example - Public key

Certify a public key with unique id `45e56e67-d813-468f-9116-4d1e611a1828` using the issuer private
key
`45e56e67-d813-468f-9116-4d1e611a1828`.
Set the Subject Name of the certificate to `C=FR, ST=IdF, L=Paris, O=AcmeTest, CN=bob@acme.com`, the
tag to `Bob` and
the certificate requested validity to 365 days.

The corresponding [KMS CLI](../kms_clients/index.md) command is

```shell
ckms certificates certify -p 45e56e67-d813-468f-9116-4d1e611a1828 -k 854d7914-3b1d-461a-a2dd-7aad27043b56 \
-d 365 -t "Bob" --subject-name "C=FR, ST=IdF, L=Paris, O=AcmeTest, CN=bob@acme.com"
```

Please note the following in the JSON TTLV of the request:

- the various Subject Name fields that are set for the certificate
- the Subject Name issuer fields are ignored: they will be copied from the certificate linked to the
  issuer private key

=== "Request"

    ```json
    {
      "tag": "Certify",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "45e56e67-d813-468f-9116-4d1e611a1828"
        },
        {
          "tag": "Attributes",
          "type": "Structure",
          "value": [
            {
              "tag": "CertificateAttributes",
              "type": "Structure",
              "value": [
                {
                  "tag": "CertificateSubjectCn",
                  "type": "TextString",
                  "value": "bob@acme.com"
                },
                {
                  "tag": "CertificateSubjectO",
                  "type": "TextString",
                  "value": "AcmeTest"
                },
                {
                  "tag": "CertificateSubjectOu",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateSubjectEmail",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateSubjectC",
                  "type": "TextString",
                  "value": "FR"
                },
                {
                  "tag": "CertificateSubjectSt",
                  "type": "TextString",
                  "value": "IdF"
                },
                {
                  "tag": "CertificateSubjectL",
                  "type": "TextString",
                  "value": "Paris"
                },
                {
                  "tag": "CertificateSubjectUid",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateSubjectSerialNumber",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateSubjectTitle",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateSubjectDc",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateSubjectDnQualifier",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateIssuerCn",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateIssuerO",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateIssuerOu",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateIssuerEmail",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateIssuerC",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateIssuerSt",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateIssuerL",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateIssuerUid",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateIssuerSerialNumber",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateIssuerTitle",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateIssuerDc",
                  "type": "TextString",
                  "value": ""
                },
                {
                  "tag": "CertificateIssuerDnQualifier",
                  "type": "TextString",
                  "value": ""
                }
              ]
            },
            {
              "tag": "Link",
              "type": "Structure",
              "value": [
                {
                  "tag": "Link",
                  "type": "Structure",
                  "value": [
                    {
                      "tag": "LinkType",
                      "type": "Enumeration",
                      "value": "PrivateKeyLink"
                    },
                    {
                      "tag": "LinkedObjectIdentifier",
                      "type": "TextString",
                      "value": "854d7914-3b1d-461a-a2dd-7aad27043b56"
                    }
                  ]
                }
              ]
            },
            {
              "tag": "ObjectType",
              "type": "Enumeration",
              "value": "Certificate"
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
                      "value": "requested_validity_days"
                    },
                    {
                      "tag": "AttributeValue",
                      "type": "ByteString",
                      "value": "333635"
                    }
                  ]
                },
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
                      "value": "5B22426F62225D"
                    }
                  ]
                }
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
      "tag": "CertifyResponse",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "974b3a79-25a8-4ace-bdd9-70f5b07695c9"
        }
      ]
    }
    ```
