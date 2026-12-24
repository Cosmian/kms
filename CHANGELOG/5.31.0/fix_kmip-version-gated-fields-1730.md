## Bug Fixes

### KMIP
- KMIP 1.x Get no longer embeds in the Key Value the attributes PyKMIP-based clients cannot decode (Random Number Generator, Alternative Name, Key Value Present, Key Value Location, PKCS#12 Friendly Name, Description, Comment). Since 5.30.0 every Get failed on such clients (e.g. VAST Data 5.6) because of the Random Number Generator attribute set on every key. Get Attributes still returns these attributes (#1730).
- KMIP 1.3 clients no longer receive the `Authenticated Encryption Tag` field, which KMIP defines only from 1.4 (§2.1.23): for KMIP 1.0–1.3 the tag is appended to the Encrypt `Data` and split off the Decrypt `Data`, as already done for 1.0–1.2 (#1730).
- KMIP 1.0–1.3 Query responses list only the operations and object types defined by the client's minor version (Discover Versions and Re-key Key Pair from 1.1; Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, RNG Retrieve/Seed, Hash, Create/Join Split Key and PGP Key from 1.2; Import and Export from 1.4) (#1730).
- KMIP 1.0–1.3 clients no longer receive Result Reasons their minor version does not define: Sensitive and Not Extractable become Permission Denied, Object Already Exists becomes Invalid Field, Key Value Not Present becomes Illegal Operation (before 1.2), Attestation Required/Failed become Authentication Not Successful (before 1.2) and Encoding Option Error becomes Invalid Field (1.0) (#1730).
- KMIP 2.0 clients no longer receive the KMIP 2.1-only Result Reasons Constraint Violation and Duplicate Process Request (now Invalid Field) and Unknown Object Group (now Item Not Found) (#1730).
- KMIP 1.3 Decrypt without Cryptographic Parameters (ECB/CBC) keeps its whole `Data`; the last 16 bytes are no longer taken for an AES-GCM tag (#1730).
