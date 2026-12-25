## Testing

- Re-enabled the exhaustive `test_set_attribute` (`ckms` integration test): key usages are passed in kebab-case as the CLI requires, and the test now asserts that `CryptographicUsageMask` cannot be deleted by the client and `ActivationDate` cannot be set on an Active object (#1463).
