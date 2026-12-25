Changelog
=========

0.2.0
-----

- ``kms_rotation_policy`` reads and writes ``RotateName`` as the KMIP 2.1 structure
  (``RotateNameValue`` + ``RotateNameType``) and stays idempotent against legacy scalar values.
- Requires Cosmian KMS 5.31.0 or later. Use 0.1.0 with KMS 5.30.x.

0.1.0
-----

- Initial release of the ``cosmian.kms`` collection.
