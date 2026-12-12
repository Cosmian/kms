## Bug Fixes

### KMIP

- Strip KMIP 2.1-only `Rotate*` attributes (`RotateAutomatic`, `RotateDate`, `RotateGeneration`, `RotateInterval`, `RotateLatest`, `RotateName`, `RotateOffset`) from KMIP 2.0 `Get`, `GetAttributes`, `GetAttributeList`, and `Export` responses ([#1683](https://github.com/Cosmian/kms/issues/1683)).
- Refuse KMIP 2.x `RequestMessage` headers with `AsynchronousIndicator = Mandatory` with `Feature Not Supported` before redeeming `Login` tickets, instead of running batch items synchronously ([#1683](https://github.com/Cosmian/kms/issues/1683)).
