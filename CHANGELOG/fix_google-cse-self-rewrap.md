## Bug Fixes

- Google CSE `rewrap`: when Google names this KACLS as the original one (`original_kacls_url` is the server's own `<kms_public_url>/google_cse`), the DEK is now unwrapped locally instead of through a `privilegedunwrap` call to itself, which always failed with 401 unless the server whitelisted its own URL. Google then kept retrying the migration and raised "Client-side encryption service unavailable" alerts.
- Google CSE unwrap operations: a wrapped key that fails AES-GCM authentication (wrong KACLS key or wrong `resource_name`) now returns `Invalid wrapped key - authentication failed: it was not wrapped by this KACLS key for this resource_name`, instead of only `OpenSSL error. Details: ErrorStack([])`. The status stays 422.
