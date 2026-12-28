# Re-Key

![Re-Key: a replacement symmetric key linked to the existing key](diagrams/re-key_overview.svg)

## Specification

This request is used to generate a replacement key for an existing symmetric key. It is analogous to the Create operation, except that attributes of the replacement key are copied from the existing key, with the exception of the attributes listed in Re-key Attribute Requirements.

As the replacement key takes over the name attribute of the existing key, Re-key SHOULD only be performed once on a given key.

The server SHALL copy the Unique Identifier of the replacement key returned by this operation into the ID Placeholder variable.

For the existing key, the server SHALL create a Link attribute of Link Type Replacement Object pointing to the replacement key. For the replacement key, the server SHALL create a Link attribute of Link Type Replaced Key pointing to the existing key.

An Offset MAY be used to indicate the difference between the Initial Date and the Activation Date of the replacement key. If no Offset is specified, the Activation Date, Process Start Date, Protect Stop Date and Deactivation Date values are copied from the existing key. If Offset is set and dates exist for the existing key, then the dates of the replacement key SHALL be set based on the dates of the existing key as follows.

## Implementation

The `Re-Key` operation replaces a symmetric key. Secret Data and key pairs are not accepted (use [Re-Key Key Pair](_re-key_key_pair.md) for key pairs).

- The identifier may be a keyset name: `my-keyset` and `my-keyset@latest` select the latest generation. Only the latest generation of a keyset can be re-keyed (see [Keysets](index.md#keysets)).
- The caller must own the key or hold an explicit `Rekey` grant; a `Get` grant is not enough. When `crypto_officer_users` is configured, the caller must also be allowed to create objects.
- The existing key must be Active, Deactivated or Compromised; any other state returns `Permission_Denied`.
- Request attributes that change the cryptographic algorithm or curve return `Invalid_Field`.
- A request `Cryptographic Length` different from the existing key's generates the new key at that length, for example AES-128 to AES-256. The length is checked as for Create: a length Create refuses is refused, and so is a length outside the `aes_key_sizes` allowlist of the configured [algorithm policy](../../certifications_and_compliance/cryptographic_algorithms/kmip_policy.md). A Re-Key that keeps the length is not checked against the policy.
- The new key is generated with the attributes of the existing key (algorithm, length unless one is requested, usage mask, …). It gets a new UID: `<keyset name>@<N>` for a keyset key, a fresh UUID otherwise.
- `Offset` is an Interval in seconds: the new key's Activation Date is `now + Offset`, and its Process Start, Protect Stop and Deactivation Dates are shifted by the same amount. Without `Offset`, these dates are copied from the existing key. The new key is Active if its Activation Date is set and not in the future, otherwise Pre-Active.
- The request `Attributes` are applied to the new key. Requested names are added to the names taken over from the existing key. Identity, links, lifecycle dates, state, rotation attributes, the Usage Limits Count and vendor attributes (tags included) in the request are ignored.
- The user tags of the existing key move to the new key, like its names: a `Locate` or a key identifier made of tags then finds the new key only, and the existing key stays reachable by its Unique Identifier. System tags (`_` prefix) and the Vault transit tags (`vault_transit:<name>`, `vault_transit_version:<N>`) stay on the existing key and are not copied. HSM keys (`hsm::…`) are not concerned: their tags are set when the key is created.
- An Active existing key becomes Deactivated (Deactivation Date = now); a Deactivated or Compromised key keeps its state.
- A wrapped key is replaced by a new key wrapped with the same wrapping key. Keys wrapped by the existing key are re-wrapped with the new key in the same commit (see [Wrapping key](index.md#2-wrapping-key)).
- An `hsm-bound` key is derived again in the HSM with the next counter; request `Attributes` are refused (see [HSM key derivation and distribution](../../hsm_support/hsm_key_derivation_distribution.md)).
- Protection Storage Masks are refused with `Feature_Not_Supported`. HSM keys also refuse `Offset` and `Attributes` with `Feature_Not_Supported`.

## Example - Refresh a Symmetric Key

The key below was created as keyset `my-keyset` (see [Keysets](index.md#keysets)); the response is the UID of the new generation.

Corresponding [KMS CLI](../../kms_clients/index.md) command:

```bash
ckms sym keys re-key --key-id my-keyset
```

=== "Request"

    ```json
    {
      "tag": "ReKey",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "my-keyset"
        }
      ]
    }
    ```

=== "Response"

    ```json
    {
      "tag": "ReKeyResponse",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "my-keyset@1"
        }
      ]
    }
    ```
