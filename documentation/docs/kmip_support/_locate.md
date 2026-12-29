# Locate

![Locate: attribute filters, search of the database and HSMs, newest-first result](diagrams/locate_overview.svg)

## Specification

This operation requests that the server search for one or more Managed Objects, depending on the attributes specified in
the request. All attributes are allowed to be used. The request MAY contain a Maximum Items field, which specifies the
maximum number of objects to be returned. If the Maximum Items field is omitted, then the server MAY return all objects
matched or MAY impose an internal maximum limit due to resource limitations.

The request MAY contain an Offset Items field, which specifies the number of objects to skip that satisfy the
identification criteria specified in the request. An Offset Items field of 0 is the same as omitting the Offset Items
field. If both Offset Items and Maximum Items are specified in the request, the server skips Offset Items objects and
returns up to Maximum Items objects.

If more than one object satisfies the identification criteria specified in the request, then the response MAY contain
Unique Identifiers for multiple Managed Objects. Responses containing Unique Identifiers for multiple objects SHALL be
returned in descending order of object creation (most recently created object first). Returned objects SHALL match all
of the attributes in the request. If no objects match, then an empty response payload is returned. If no attribute is
specified in the request, any object SHALL be deemed to match the Locate request. The response MAY include Located Items
which is the count of all objects that satisfy the identification criteria.

The server returns a list of Unique Identifiers of the found objects, which then MAY be retrieved using the Get
operation. If the objects are archived, then the Recover and Get operations are REQUIRED to be used to obtain those
objects. If a single Unique Identifier is returned to the client, then the server SHALL copy the Unique Identifier
returned by this operation into the ID Placeholder variable. If the Locate operation matches more than one object, and
the Maximum Items value is omitted in the request, or is set to a value larger than one, then the server SHALL empty the
ID Placeholder, causing any subsequent operations that are batched with the Locate, and which do not specify a Unique
Identifier explicitly, to fail. This ensures that these batched operations SHALL proceed only if a single object is
returned by Locate.

![Locate batched with Get: the ID Placeholder rule](diagrams/locate_batch-get.svg)

The Date attributes in the Locate request (e.g., Initial Date, Activation Date, etc.) are used to specify a time or a
time range for the search. If a single instance of a given Date attribute is used in the request (e.g., the Activation
Date), then objects with the same Date attribute are considered to be matching candidate objects. If two instances of
the same Date attribute are used (i.e., with two different values specifying a range), then objects for which the Date
attribute is inside or at a limit of the range are considered to be matching candidate objects. If a Date attribute is
set to its largest possible value, then it is equivalent to an undefined attribute.

When the Cryptographic Usage Mask attribute is specified in the request, candidate objects are compared against this
field via an operation that consists of a logical AND of the requested mask with the mask in the candidate object, and
then a comparison of the resulting value with the requested mask. For example, if the request contains a mask value of
10001100010000, and a candidate object mask contains 10000100010000, then the logical AND of the two masks is
10000100010000, which is compared against the mask value in the request (10001100010000) and the match fails. This means
that a matching candidate object has all of the bits set in its mask that are set in the requested mask, but MAY have
additional bits set.

When the Usage Limits attribute is specified in the request, matching candidate objects SHALL have a Usage Limits Count
and Usage Limits Total equal to or larger than the values specified in the request.

When an attribute that is defined as a structure is specified, all of the structure fields are not REQUIRED to be
specified. For instance, for the Link attribute, if the Linked Object Identifier value is specified without the Link
Type value, then matching candidate objects have the Linked Object Identifier as specified, irrespective of their Link
Type.

When the Object Group attribute and the Object Group Member flag are specified in the request, and the value specified
for Object Group Member is `Group Member Fresh`, matching candidate objects SHALL be fresh objects from the object
group. If there are no more fresh objects in the group, the server MAY choose to generate a new object on-the-fly, based
on server policy. If the value specified for Object Group Member is `Group Member Default`, the server locates the
default object as defined by server policy.

The Storage Status Mask field is used to indicate whether on-line objects (not archived or destroyed), archived objects,
destroyed objects or any combination of the above are to be searched.The server SHALL NOT return unique identifiers for
objects that are destroyed unless the Storage Status Mask field includes the Destroyed Storage indicator. The server
SHALL NOT return unique identifiers for objects that are archived unless the Storage Status Mask field includes the
Archived Storage indicator.

## Implementation

Locate allows finding objects:

- by their tags (see [tagging](./tagging.md))
- by their `Cryptographic Algorithm`. Some supported values are: `AES`, `RSA`, `ECDSA`, `ECDH`, `EC`,
   `ChaCha20`, `Poly1305`,
   `ChaCha20Poly1305`, `Ed25519`, `Ed448`, `CoverCrypt`
- by their `Key Format Type`. Some supported values are: `Raw`, `Opaque`, `PKCS1`, `PKCS8`, `X509`, `ECPrivateKey`,
   `TransparentSymmetricKey`, `TransparentRSAPrivateKey`, `TransparentRSAPublicKey`, `TransparentECPrivateKey`,
   `TransparentECPublicKey`, `PKCS12`, `CoverCryptSecretKey`, `CoverCryptPublicKey`
- by their links to other objects:
    - a public key (`Public Key Link`)
    - a private key (`Private Key Link`)
    - a certificate (`Certificate Link`)
- for certificates:
    - by subject common name
    - by certificate spki
- `Object Group Member` filtering is rejected with `Feature_Not_Supported`.
- by any other attribute: every attribute of the request must match (KMIP 2.1 §6.1.28); none is ignored.
- A `Unique Identifier` filter given as an Integer or an Enumeration (ID Placeholder, …) designates an earlier
  item of the same batch (KMIP 2.1 §4.58). Outside a batch it is rejected with `Feature_Not_Supported`.
- An attribute sent with no value in it (an empty structure such as `Cryptographic Parameters`) is rejected with
  `Invalid_Field`.
- An attribute name (tag) that is not a KMIP attribute known to the server, for example an unknown name in JSON or
  an unknown `0x54xxxx` extension tag in binary TTLV, is rejected with `Invalid_Attribute`. Vendor attributes are
  sent as `Attribute` (Vendor Identification, Attribute Name, Attribute Value) and are accepted.
- HSM keys are matched on their Unique Identifier, State, Object Type, Cryptographic Algorithm, Cryptographic Length,
  Cryptographic Usage Mask, Cryptographic Domain Parameters, Key Format Type, Sensitive, Activation Date,
  Deactivation Date, Rotate Name, Rotate Date, Rotate Interval, Rotate Generation, the `hsm-label` vendor attribute
  and tags only.
  A filter on any other attribute, or a date range, returns no HSM key.
- by storage status: online by default, or destroyed when `Destroyed Storage` is requested.

!!! note "Archived objects stay on-line"
    The Specification above is the KMIP text. Eviden KMS keeps archived objects on-line: [Archive](_archive.md) only
    sets the Archive Date. A default Locate therefore returns archived objects, and a Storage Status Mask with only
    `Archival Storage` matches nothing. See the [deviation](support.md#deviations-from-the-kmip-specification) and the
    [managed-object lifecycle](lifecycle.md#storage-status-and-the-disabled-flag).

When `Maximum Items`, `Offset Items`, or the server result cap limits a response, Eviden KMS omits `Located Items` rather than report a partial count.

Results are returned newest first: descending Initial Date, ties broken by ascending Unique Identifier, merged across
the database and HSMs. A request returns at most 1000 identifiers. A negative `Offset Items` returns
`Invalid_Field`. `Maximum Items` set to 0 returns an empty response.

The certificate metadata the server sets (KMIP 2.1 §4.6 `Certificate Subject *` / `Certificate Issuer *`,
X.509 Certificate Identifier, Digital Signature Algorithm) is stored when a certificate is registered,
imported or certified, so Locate matches it. Certificates stored before 5.32.0 report these values in
Get Attributes but are not found by them until they are re-registered.
The X.509 Certificate Issuer / Subject Structures (§4.62, §4.63) are response-only: a Locate that
filters on one returns `Feature_Not_Supported`. Their Text String form is accepted as before.

### Paging through results

A request returns at most 1000 identifiers, whatever its `Maximum Items`, and `Offset Items` is accepted up to
1 000 000. More objects may match when a response holds a full page and no `Located Items`: send the same request
again with `Offset Items` increased by the number of identifiers received.

With `ckms`, `--maximum-items N` sets `Maximum Items` and `--offset-items M` sets `Offset Items`. The identifiers stay
on stdout, one per line; when more objects may match, `ckms` prints the next offset on stderr. For three keys tagged
`my-tag`:

```sh
ckms locate --tag my-tag --maximum-items 2
# stdout: 2 identifiers
# stderr: More objects may match: run again with --offset-items 2
ckms locate --tag my-tag --maximum-items 2 --offset-items 2
# stdout: the third identifier, no hint
```

A page that holds exactly the last matching objects also prints the hint; the next run then prints
`No object found.`.

The Web UI Locate page requests 1000 identifiers at a time. When more objects may match, it shows a **Load more**
button that appends the next 1000 to the results table, so the column sorters and filters apply to every loaded row.

## Example - Symmetric Keys using the `_kk` tag

All symmetric keys are tagged with the system tag `_kk`.
Multiple tags can be used locate objects; a JSON array of tags is used to specify multiple tags which is then
serialized to hex.

=== "Request"

    ```json
    {
      "tag": "Locate",
      "type": "Structure",
      "value": [
        {
          "tag": "Attributes",
          "type": "Structure",
          "value": [
            {
              "tag": "Attribute",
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
                  "type": "TextString",
                  "value": "[\"_kk\"]"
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
      "tag": "LocateResponse",
      "type": "Structure",
      "value": [
        {
          "tag": "LocatedItems",
          "type": "Integer",
          "value": 8
        },
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "027cced1-ff2b-4bd3-a200-db1041583bdc"
        },
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "1a35b3be-1a1a-4798-a3aa-d9fc67298461"
        },
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "5dc81bb2-648f-485f-b804-c6ea45467056"
        },
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "6ce69a21-5b4b-470a-84e7-0e1385947527"
        },
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "ad9ba3be-93c7-4fac-a271-ef186fd645ce"
        },
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "bac520f6-461f-40e5-b8f2-7927d8ae310b"
        },
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "da5844b6-4d29-46b8-a657-9dfd449f8560"
        },
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "ebddca55-6027-4c86-ac1f-6b38dcfd6ead"
        }
      ]
    }
    ```

!!! note "Example abridged"
    The identifiers in this response are not shown in newest-first order.
