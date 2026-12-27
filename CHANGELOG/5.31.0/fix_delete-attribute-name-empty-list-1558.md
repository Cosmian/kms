## Bug Fixes

- `DeleteAttribute` on `Name` no longer leaves an empty name list when the last name is removed; the attribute is dropped, so `GetAttributes` no longer fails with `missing field NameValue` (#1558).

## Testing

- Added `test_issue_1558_delete_only_name_then_get_attributes` (`ckms` integration test).
