# Managed-object lifecycle

Every key, certificate and secret stored by the Eviden KMS carries a KMIP **State**. The state
decides which operations the server accepts on the object. Two more properties are independent
of the state: the **Archive Date** (set by Archive, removed by Recover) and the vendor
**disabled** flag (the [emergency kill-switch](../configuration/authorization/key_disable.md)).
This page describes the states, how an object moves between them, what each state allows, and
who may change it.

![Managed-object lifecycle: six KMIP states, their transitions, and the orthogonal Archive Date and disabled flag](diagrams/lifecycle_overview.svg)

## States

KMIP 2.1 §4.57 defines six states. There is no "Archived" state: archiving an object does not
change its state.

| State                   | Enumeration value | Meaning (KMIP 2.1 §4.57)                                                                                                                         |
| ----------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `PreActive`             | `0x1`             | The object exists and SHALL NOT be used for any cryptographic purpose.                                                                           |
| `Active`                | `0x2`             | The object may be used for every purpose its Cryptographic Usage Mask allows.                                                                    |
| `Deactivated`           | `0x3`             | The object SHALL NOT be used to apply cryptographic protection (encrypt, sign, wrap, MAC, derive); it may still process protected information. |
| `Compromised`           | `0x4`             | Same restriction as `Deactivated`; processing is reserved to clients trusted to use compromised objects.                                        |
| `Destroyed`             | `0x5`             | The key material is gone; the object SHALL NOT be used for any cryptographic purpose. Its metadata is kept.                                     |
| `Destroyed_Compromised` | `0x6`             | `Destroyed`, and the compromised status is retained for audit.                                                                                   |

A Create, Create Key Pair or Register request without an Activation Date creates the object in
`PreActive`; an Activation Date already reached makes it `Active`.

## Transitions

KMIP 2.1 §4.57 numbers ten transitions and states: "Only the transitions described above are
permitted." The server implements them as follows.

| #   | From → To                               | Trigger                                                                                              |
| --- | --------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| 1   | (none) → `PreActive`                    | Create, Create Key Pair, Register (directly `Active` when the Activation Date is already reached)     |
| 2   | `PreActive` → `Destroyed`               | [Destroy](_destroy.md)                                                                               |
| 3   | `PreActive` → `Compromised`             | [Revoke](_revoke.md) with reason `KeyCompromise` or `CACompromise`                                   |
| 4   | `PreActive` → `Active`                  | [Activate](_activate.md), a Modify Attribute that sets the Activation Date to now or the past, or the Activation Date is reached |
| 5   | `Active` → `Compromised`                | Revoke with a compromise reason                                                                      |
| 6   | `Active` → `Deactivated`                | Revoke with any other reason, or the Deactivation Date is reached                                    |
| 7   | `Deactivated` → `Destroyed`             | Destroy                                                                                              |
| 8   | `Deactivated` → `Compromised`           | Revoke with a compromise reason                                                                      |
| 9   | `Compromised` → `Destroyed_Compromised` | Destroy                                                                                              |
| 10  | `Destroyed` → `Destroyed_Compromised`   | Revoke with a compromise reason                                                                      |

Server specifics:

- **An `Active` object cannot be destroyed.** KMIP lists no `Active` → `Destroyed` transition:
  Destroy returns `Wrong_Key_Lifecycle_State`. Revoke the object first.
- **Date-based transitions are applied on access.** When an
  object is read for an operation, the server computes the due transition from its Activation
  Date and Deactivation Date (`PreActive` → `Active`, chained with `Active` → `Deactivated`),
  stores the new state, then runs the operation on it. Activate itself is excluded, so it still
  sees `PreActive`. Locate applies the same computation when it filters on State, without
  storing it.
- **Revoke reasons.** `KeyCompromise` and `CACompromise` lead to `Compromised` (or
  `Destroyed_Compromised` from `Destroyed`). Every other reason moves `Active` to `Deactivated`
  and succeeds without change on `Deactivated`, `Destroyed` and `Destroyed_Compromised`
  objects. Any other combination, such as a non-compromise Revoke of a `PreActive` object,
  returns `Wrong_Key_Lifecycle_State`.
- **Activate** only accepts `PreActive` objects; any other state returns
  `Wrong_Key_Lifecycle_State`.

## Which operations each state allows

✅ means the state does not block the operation (permissions, usage masks and the operation's
own checks still apply). Error codes are the KMIP Result Reasons the server returns.

| State                   | Get                | Export                  | Get Attributes | Add / Set / Modify / Delete Attribute | Encrypt, Sign, MAC          | Decrypt, Signature Verify, MAC Verify              | Re-key, Re-key Key Pair     | Activate                    | Revoke                      | Destroy                     | Archive, Recover |
| ----------------------- | ------------------ | ----------------------- | -------------- | ------------------------------------- | --------------------------- | -------------------------------------------------- | --------------------------- | --------------------------- | --------------------------- | --------------------------- | ---------------- |
| `PreActive`             | ✅                 | ✅                      | ✅             | ✅                                    | `Wrong_Key_Lifecycle_State` | `Wrong_Key_Lifecycle_State`                        | `Permission_Denied`         | ✅ → `Active`               | compromise only             | ✅                          | ✅               |
| `Active`                | ✅                 | ✅                      | ✅             | ✅                                    | ✅                          | ✅                                                 | ✅                          | `Wrong_Key_Lifecycle_State` | ✅                          | `Wrong_Key_Lifecycle_State` | ✅               |
| `Deactivated`           | ✅                 | ✅                      | ✅             | ✅                                    | `Wrong_Key_Lifecycle_State` | ✅                                                 | ✅                          | `Wrong_Key_Lifecycle_State` | ✅                          | ✅                          | ✅               |
| `Compromised`           | ✅                 | ✅                      | ✅             | ✅                                    | `Wrong_Key_Lifecycle_State` | ✅                                                 | ✅                          | `Wrong_Key_Lifecycle_State` | `Wrong_Key_Lifecycle_State` | ✅                          | ✅               |
| `Destroyed`             | `Object_Destroyed` | ✅ (no key material)    | ✅             | `Object_Not_Found`                    | `Item_Not_Found`            | `Item_Not_Found`                                   | `Item_Not_Found`            | `Wrong_Key_Lifecycle_State` | ✅                          | `Object_Destroyed`          | `Item_Not_Found` |
| `Destroyed_Compromised` | `Object_Destroyed` | ✅ (no key material)    | ✅             | `Object_Not_Found`                    | `Item_Not_Found`            | `Item_Not_Found`                                   | `Item_Not_Found`            | `Wrong_Key_Lifecycle_State` | non-compromise only         | `Object_Destroyed`          | `Item_Not_Found` |

Revoke cells refer to the reason rules of the previous section: "compromise only" means a
non-compromise reason returns `Wrong_Key_Lifecycle_State`, "non-compromise only" means a
compromise reason does. Locate is not listed: it searches every state (see
[Storage status](#storage-status-and-the-disabled-flag)). CMS decrypt (the `/cms` endpoints)
looks the key up before decrypting and returns `Object_Not_Found` for a `Compromised` key.

The unit tests `state_allows_matrix` and `disabled_allows_matrix`
(`crate/server/src/core/retrieve_object_utils.rs`) pin the retrieval check used by Get,
Export, the attribute operations, Activate, Validate and the CMS and JOSE endpoints;
`accepted_states_matrix` (`crate/server/src/core/operations/key_ops/crypto_op.rs` and the
Re-key modules) pins the states the cryptographic operations and Re-key accept.

## Storage status and the disabled flag

KMIP describes three storage statuses: on-line, archived and destroyed. In the Eviden KMS an
object is destroyed when its state is `Destroyed` or `Destroyed_Compromised`; every other
object is on-line.

- **Archive and Recover.** [Archive](_archive.md) only records the client's request: it sets
  the Archive Date and the Last Change Date. The object stays on-line and keeps working:
  Get, Export, Locate and the cryptographic operations behave as before. Recover deletes the
  Archive Date. Archiving an archived object returns `Object_Archived`; recovering an object
  that is not archived succeeds without change. See the
  [deviation](support.md#deviations-from-the-kmip-specification). With the CLI:
  `ckms archive -i <id>` and `ckms recover -i <id>`.
- **Locate.** Since archived objects stay on-line, a default [Locate](_locate.md) returns them,
  and a Storage Status Mask with only Archival Storage matches nothing.
- **Disabled.** The disabled flag is a vendor extension, set and cleared by the
  [key disable](../configuration/authorization/key_disable.md) endpoints. It does not change
  the state. While it is set, the server refuses every operation on the object
  (`Wrong_Key_Lifecycle_State`; Re-key and Re-key Key Pair return `Permission_Denied`) except
  Get Attributes, Add, Set, Modify and Delete Attribute, Activate, Revoke and Destroy, plus
  Archive, Recover and Locate, which only read attributes.

The three properties combine freely. Example: a key that was revoked (state `Deactivated`),
then archived (Archive Date set) and disabled can still be found by Locate and inspected with
Get Attributes; Decrypt is refused because the key is disabled; once enabled again, Decrypt
works, because `Deactivated` allows it and the Archive Date blocks nothing.

## Who may run each lifecycle operation

| Operation                         | Allowed users                                                                                                                                           |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Activate                          | the owner, an active [Crypto Officer](../configuration/authorization/key_ceremony.md), or a user granted `activate` or `get` on the object               |
| Revoke                            | the owner, an active Crypto Officer, or a user granted `revoke` on the object                                                                           |
| Destroy                           | the owner, an active Crypto Officer, or a user granted `destroy` on the object; HSM keys: the HSM administrator only                                    |
| Archive, Recover                  | the owner or an active Crypto Officer only (a grant is not enough, else `Permission_Denied`); HSM keys return `Feature_Not_Supported`                   |
| Disable                           | an active Crypto Officer when one is configured, otherwise the owner or a user granted `revoke`                                                         |
| Enable                            | an active Crypto Officer when one is configured, otherwise the owner only                                                                               |

The Crypto Officer bypass never applies to HSM keys.

## Related pages

- [Activate](_activate.md), [Revoke](_revoke.md), [Destroy](_destroy.md),
  [Archive and Recover](_archive.md), [Locate](_locate.md)
- [Disabling a key (emergency kill-switch)](../configuration/authorization/key_disable.md)
- [KMIP support summary](support.md)
