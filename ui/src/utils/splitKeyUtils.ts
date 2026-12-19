/**
 * Shared utilities for building KMIP `CreateSplitKey` / `JoinSplitKey` TTLV requests.
 *
 * Used by the Split Key / Join Split Key pages and the Crypto Officer ceremony
 * workflow to ensure a single, consistent request shape. `ObjectType` is the
 * first field and is required (non-`Option`) by the server.
 */

/**
 * Build a `CreateSplitKey` TTLV request for an AES-256 symmetric key.
 * `threshold` below `n` selects Shamir M-of-N sharing; otherwise XOR n-of-n is used.
 */
export const buildCreateSplitKeyRequest = (keyId: string, n: number, threshold: number = n) => ({
    tag: "CreateSplitKey",
    type: "Structure",
    value: [
        { tag: "ObjectType", type: "Enumeration", value: "SymmetricKey" },
        { tag: "UniqueIdentifier", type: "TextString", value: keyId },
        { tag: "SplitKeyParts", type: "Integer", value: n },
        { tag: "SplitKeyThreshold", type: "Integer", value: threshold },
        { tag: "SplitKeyMethod", type: "Enumeration", value: threshold < n ? "PolynomialSharingPrimeField" : "XOR" },
    ],
});

/**
 * Build a `JoinSplitKey` TTLV request. Each share is a repeated `UniqueIdentifier`
 * (KMIP 2.1 §6.1.27); the server reads the split method and threshold from the shares.
 */
export const buildJoinSplitKeyRequest = (shareIds: string[], objectType: string) => ({
    tag: "JoinSplitKey",
    type: "Structure",
    value: [
        { tag: "ObjectType", type: "Enumeration", value: objectType },
        ...shareIds.map((id) => ({ tag: "UniqueIdentifier", type: "TextString", value: id })),
    ],
});
