# Archive and Recover

![Archive and Recover: owner or Crypto Officer check, then the Archive Date is set or deleted; the object stays on-line](diagrams/archive_overview.svg)

## Specification

KMIP 2.1 §6.1.4: Archive "is used to specify that a Managed Object MAY be archived. The actual time when the object is
archived, the location of the archive, or level of archive hierarchy is determined by the policies within the key
management system and is not specified by the client." The request "is only an indication from a client that, from its
point of view, the key management system MAY archive the object." Re-archiving an archived object fails with
`Object Archived` (Table 175).

KMIP 2.1 §6.1.42: Recover "is used to obtain access to a Managed Object that has been archived. [...] Once the response
is received, the object is now on-line, and MAY be obtained (e.g., via a Get operation). Special authentication and
authorization SHOULD be enforced to perform this request."

## Implementation

The Eviden KMS has no archival tier: every object stays on-line. Archive records the request, Recover cancels it.

- **Archive** sets the Archive Date and the Last Change Date. The object keeps its state and stays usable: Get,
  Export, Locate and the cryptographic operations are unaffected. Archiving an archived object returns
  `Object_Archived`.
- **Recover** deletes the Archive Date and sets the Last Change Date. On an object that is not archived it succeeds
  without change.
- Only the owner or an active Crypto Officer may run them; any other caller gets `Permission_Denied`, even with a
  grant on the object. An unknown object returns `Object_Not_Found`.
- Destroyed objects return `Item_Not_Found`; HSM objects return `Feature_Not_Supported`.
- An Archive Date sent in a Create, Create Key Pair or Register request is ignored, and a Re-key or Re-certify
  replacement starts without one.

Archive is not a state: see the [managed-object lifecycle](lifecycle.md) and the
[deviation](support.md#deviations-from-the-kmip-specification) for Locate.

## Example - Archive a symmetric key

Archiving key `44c90cbe-5375-4474-9a49-1c98f9d265ed`.

Corresponding [KMS CLI](../kms_clients/index.md) command (`--id` or `--tag` selects any object type):

```bash
  ckms archive -i 44c90cbe-5375-4474-9a49-1c98f9d265ed
```

=== "Request"

    ```json
    {
      "tag": "Archive",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "44c90cbe-5375-4474-9a49-1c98f9d265ed"
        }
      ]
    }
    ```

=== "Response"

    ```json
    {
      "tag": "ArchiveResponse",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "44c90cbe-5375-4474-9a49-1c98f9d265ed"
        }
      ]
    }
    ```

A Get Attributes of the key then returns its Archive Date, and its state is unchanged:

```json
{
  "tag": "GetAttributesResponse",
  "value": [
    {
      "tag": "UniqueIdentifier",
      "type": "TextString",
      "value": "44c90cbe-5375-4474-9a49-1c98f9d265ed"
    },
    {
      "tag": "Attributes",
      "value": [
        { "tag": "ArchiveDate", "type": "DateTime", "value": "2026-12-28T06:50:10Z" },
        { "tag": "State", "type": "Enumeration", "value": "Active" }
      ]
    }
  ]
}
```

Archiving it again returns `Object_Archived`: `Archive: object 44c90cbe-5375-4474-9a49-1c98f9d265ed is already
archived`.

## Example - Recover a symmetric key

Corresponding [KMS CLI](../kms_clients/index.md) command:

```bash
  ckms recover -i 44c90cbe-5375-4474-9a49-1c98f9d265ed
```

=== "Request"

    ```json
    {
      "tag": "Recover",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "44c90cbe-5375-4474-9a49-1c98f9d265ed"
        }
      ]
    }
    ```

=== "Response"

    ```json
    {
      "tag": "RecoverResponse",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "44c90cbe-5375-4474-9a49-1c98f9d265ed"
        }
      ]
    }
    ```
