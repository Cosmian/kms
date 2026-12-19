# Encrypting and Decrypting at Scale

The Eviden KMS is architected specifically to deliver high-performance cryptography at scale for enterprise
applications.

![KMS instances next to applications, on premise and in the cloud, with an HSM](diagrams/encrypting_and_decrypting_at_scale_overview.svg)

## Scalability Design

The KMS scales efficiently through:

- **Vertical scaling**: Adding CPUs on the same machine
- **Horizontal scaling**: Deploying across multiple machines with load balancing
- **High availability**: Support for [high-availability configuration](../installation/high_availability_mode.md)

## Performance Considerations

Cryptographic operations themselves are rarely the bottleneck. The key factors affecting overall performance are:

1. **Network latency**: Minimizing the distance between the KMS and client applications
2. **CPU resources**: Allocating sufficient processing power for concurrent operations
3. **Database performance**: Using optimized [database configurations](../configuration/database/configuration.md)

## Deployment Architecture

The optimal architecture places KMS instances as close as possible to the applications they serve. Thanks to Eviden
KMS's:

- Stateless design
- Per-CPU pricing model
- Containerized an OS packaged deployment option

This makes it practical to deploy KMS instances in multiple locations, including:

- Private data centers
- Edge locations
- Public cloud environments

![KMS instances deployed in private data centers, at the edge and in the cloud](diagrams/encrypting_and_decrypting_at_scale_locations.svg)

## Security Considerations

Placing KMS instances closer to applications can introduce security challenges by potentially exposing key material in
less trusted environments.

### HSM Integration

To maintain strong security while preserving performance, Eviden KMS can be backed by Hardware Security Modules (HSMs):

- HSM integration details are explained in the [HSM support section](../hsm_support/introduction/index.md)
- HSM master keys wrap all application keys handled by the KMS
- This protects keys at rest while only exposing the cleartext application keys in memory cache; the cache expiration
  delay is configurable
- Supported HSMs include [Trustway Proteccio](../hsm_support/proteccio.md), [Crypt2Pay](../hsm_support/crypt2pay.md) and [Utimaco](../hsm_support/utimaco.md)

For additional security details, see the [FIPS 140-3 compliance](../certifications_and_compliance/fips.md) and [zeroization](../certifications_and_compliance/zeroization.md)
documentation.

### Additional Protection in Public Clouds

For deployments in public clouds, consider using the [Eviden VM](https://cosmian.com/marketplaces/) to run the KMS.
The Eviden VM provides memory and disk encryption and verifiability of the KMS's integrity.

Pre-packaged KMS in Eviden VMs is available on
the [Azure, GCP, and AWS marketplaces](https://cosmian.com/marketplaces/).

## Integration Examples

For practical examples of integrating the KMS for high-volume operations, see:

- [Client-side and application-level encryption](./client_side_and_application_level_encryption.md)
- [Google Workspace Client-Side Encryption](../integrations/cloud_providers/google_workspace_client_side_encryption_cse/getting_started/index.md)
- [Microsoft Double Key Encryption](../integrations/cloud_providers/microsoft_365_double_key_encryption_dke/index.md)
