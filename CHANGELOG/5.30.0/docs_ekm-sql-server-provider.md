## Documentation

- Microsoft SQL Server EKM: aligned the integration page with the `ekm_sql_server` provider 0.2.0 (deployment script steps and flags, configuration field reference, supported algorithms, uninstall procedure, integration test prerequisites, troubleshooting) and added the Auth Verifier block to `config.toml.example`.

## Testing

- Added `ekm_provider` server test pinning the KMIP calls the SQL Server EKM provider relies on (key names and tags, Pre-Active state, RSA-OAEP-SHA256 and AES-CBC round trips).
