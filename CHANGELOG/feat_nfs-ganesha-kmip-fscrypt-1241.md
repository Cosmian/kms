## Features

### NFS-Ganesha kmip_fscrypt integration (#1241)

- New integration page [NFS-Ganesha](documentation/docs/integrations/storage/nfs_ganesha.md): how to feed fscrypt master keys of CephFS exports from the KMS through the NFS-Ganesha `kmip_fscrypt` plugin, with the supported versions and the limitations found while testing (keys must be imported, not generated).

## Testing

- `mise run test:interop:nfs-ganesha`: a real NFS-Ganesha V15.13 (built from source with the `kmip_fscrypt` plugin) and a single-node Ceph 21 cluster run in Docker against a KMS over mutual-TLS KMIP. The test checks that the plugin Gets the key, that the export root becomes encrypted, that the same key unlocks it after a restart, and that a different key, an unknown key and no key are all refused.
