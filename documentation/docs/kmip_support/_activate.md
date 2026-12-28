# Activate

![Activate: permission check, Pre-Active only, state set to Active with the Activation Date](diagrams/activate_overview.svg)

## Specification

This operation requests the server to activate a Managed Object. The operation SHALL only be performed on an object in
the Pre-Active state and has the effect of changing its state to Active, and setting its Activation Date to the current
date and time.

## Implementation

The object is retrieved for the caller first: the owner, an active Crypto Officer, or a user granted `activate` or
`get` on it. Otherwise, or if the object does not exist, the server returns `Object_Not_Found`.

- Only Symmetric Keys, Public Keys, Private Keys, Split Keys, Secret Data and Certificates can be activated; other
  object types return `Invalid_Object_Type`.
- A `Pre-Active` object becomes `Active` and its Activation Date is set to the current time.
- Any other state (`Active`, `Deactivated`, `Compromised`, `Destroyed`, `Destroyed Compromised`) returns
  `Wrong_Key_Lifecycle_State`.
- Activate is accepted on a [disabled](../configuration/authorization/key_disable.md) object; the flag stays set.

A Create request without an Activation Date creates a `Pre-Active` object. An object also becomes `Active` without
Activate when its Activation Date is reached or modified to a past date: see the
[managed-object lifecycle](lifecycle.md).

## Example - Symmetric key

Activating the `Pre-Active` key `44c90cbe-5375-4474-9a49-1c98f9d265ed`.

Corresponding [KMS CLI](../kms_clients/index.md) command:

```bash
  ckms sym keys activate -k 44c90cbe-5375-4474-9a49-1c98f9d265ed
```

=== "Request"

    ```json
    {
      "tag": "Activate",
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
      "tag": "ActivateResponse",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "44c90cbe-5375-4474-9a49-1c98f9d265ed"
        }
      ]
    }
    ```

Activating the same key again returns `Wrong_Key_Lifecycle_State`:
`Activate: Object 44c90cbe-5375-4474-9a49-1c98f9d265ed is already in Active state`.
