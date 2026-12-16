## Bug Fixes

### KMIP
- KMIP 1.x Get no longer embeds in the Key Value the attributes PyKMIP-based clients cannot decode (Random Number Generator, Alternative Name, Key Value Present, Key Value Location, PKCS#12 Friendly Name, Description, Comment). Since 5.30.0 every Get failed on such clients (e.g. VAST Data 5.6) because of the Random Number Generator attribute set on every key. Get Attributes still returns these attributes (#1730).
