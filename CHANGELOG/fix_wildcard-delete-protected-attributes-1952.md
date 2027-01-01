## Bug Fixes

### KMIP

- Delete Attribute of every vendor attribute (attribute reference `VendorExtension`) now succeeds when the object carries only protected vendor attributes (server-owned ones, or user tags), and keeps them. It failed with `Attribute_Not_Found: the attribute is not set on the object` although they were set. It still fails with `Attribute_Not_Found` when the object carries no vendor attribute other than its `_` system tags ([#1952](https://github.com/Cosmian/kms/issues/1952)).
