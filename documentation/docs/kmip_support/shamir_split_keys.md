# Shamir split keys (M-of-N)

`CreateSplitKey` can split a key into **N shares** so that **any M of them** rebuild it and
fewer than M reveal nothing. This page explains how the server does it with the
`cosmian_crypto_core` Shamir implementation, and what a share contains.

![Shamir M-of-N split key: the key is wrapped under a key-wrapping key shared with a polynomial](diagrams/shamir_split_keys.svg)

## When to use it

| Method (KMIP *Split Key Method*) | Shares needed | `ckms` option |
|---|---|---|
| `XOR` (default) | all N (n-of-n) | `--method xor` |
| `Polynomial Sharing Prime Field` | any M of N, with 2 ≤ M ≤ N ≤ 255 | `--method polynomial-prime-field` (alias `shamir`), or `--threshold M` below `--total-parts` |

`Polynomial Sharing GF 2^8` and `GF 2^16` are refused with `Feature Not Supported`.

## How a split works

`cosmian_crypto_core` implements Shamir sharing over the **P-256 scalar field**: a share is a
point of a random polynomial of degree M-1, and the constant term is the shared secret. The
library cannot share arbitrary bytes. It *generates* its secret: the SHA3-256 hash of the
constant term, 32 bytes. The KMS therefore uses that value as a **key-wrapping key**:

1. A random polynomial of degree M-1 is drawn over the P-256 scalar field. Its coefficients
   come from a generator seeded with 32 bytes of the server's `KmsRng` (the OpenSSL DRBG),
   so all sharing entropy descends from the server's approved random source.
2. The shared secret is SHA3-256 of the polynomial's constant term. It is an AES-256 key.
3. The key being split, of any length, is wrapped with that AES-256 key using
   RFC 5649 (AES key wrap with padding).
4. Share *i* is the point of the polynomial at *x = i* (the KMIP Key Part Identifier),
   serialised with its threshold, followed by the wrapped key. Every share carries the same
   wrapped key.

The share's KMIP *Prime Field Size* is the P-256 group order. Any other value is refused.

## How a join works

`JoinSplitKey` with at least M shares:

1. Checks that all shares are well formed, have the same threshold and carry the same
   wrapped key, and that no share index is repeated.
2. Interpolates the polynomial at 0 to recover the constant term, then derives the
   AES-256 wrapping key with SHA3-256.
3. Unwraps the key. RFC 5649 key wrap is integrity-protected, so a **corrupted share**, or
   shares of **different splits**, make the unwrap fail and the join is refused with
   `Invalid Field`. Fewer than M shares are refused before any computation.

## Security notes

- Fewer than M shares give no information on the constant term, and so none on the
  wrapping key or the key.
- Every share contains the wrapped key. That is safe, because the wrapping key is only
  recoverable from M shares.
- Like `XOR` shares, Shamir shares are marked `Sensitive` unless the client says otherwise,
  and a `Sensitive` or non-extractable key cannot be split.
- Secret sharing is plain arithmetic on key material; it is not a FIPS-approved function. It
  is available in FIPS builds like `XOR`.
- In a [Crypto Officer ceremony](../configuration/authorization/key_ceremony.md) every share
  is always required (n-of-n), whatever threshold is requested.
- **Downgrade.** A KMS version without Shamir support keeps the stored shares but refuses to
  join them. Join them before a downgrade, or keep the original key.

## Example

```bash
# Split an AES-256 key into 3 shares; any 2 rebuild it
ckms sym keys create-split-key --key-id <key-id> --parts 3 --threshold 2

# Join two of the three shares
ckms sym keys join-split-key <share-1-id> <share-3-id>
```

See [KMIP support](support.md) for the exact protocol behaviour of `Create Split Key` and
`Join Split Key`.
