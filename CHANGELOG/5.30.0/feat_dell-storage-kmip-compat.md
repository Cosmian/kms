## Documentation

- Added integration pages for Dell Data Domain (DD Encryption) and Dell SAN storage (PowerStore, PowerMax, Unity XT). The SAN page states that Dell's KTP client only accepts qualified KMIP vendors, so Dell E-Lab qualification is required.

## Testing

- Added the `dell_data_domain` and `dell_san_ktp` test vectors (KMIP 1.2, derived from Dell documentation, not live captures), including Application Specific Information over KMIP 1.x.
- Added `ttlv_tests::integrations::dell_san`, replaying the `dell_san_ktp` vector requests (Username and Password credentials) over the KMIP socket on port 5696.
