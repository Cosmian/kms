# Eviden KMS

!!! warning "Warning"

    Cosmian has become part of [Eviden](https://eviden.com/). The Cosmian KMS is now the **Eviden KMS**.

The **Eviden KMS** is a high-performance, [**source available**](https://github.com/Cosmian/kms), [**FIPS 140-3 compliant**](./certifications_and_compliance/fips.md) server application written in [**Rust**](https://www.rust-lang.org/) with unique capabilities.

The **Eviden KMS** presents some unique features, such as:

![Eviden KMS unique features: integrations and capabilities around the KMS](./images/kms_unique_features.svg)

|Area|Integrations and capabilities|
|---|---|
|**Use cases**|<img src="./images/logos/generic-lock.svg" alt="" height="16" align="top"> [large-scale encryption/decryption](./use_cases/encrypting_and_decrypting_at_scale.md) · <img src="./images/logos/generic-key.svg" alt="" height="16" align="top"> [client-side/application-level encryption](./use_cases/client_side_and_application_level_encryption.md) · <img src="./images/logos/generic-shield.svg" alt="" height="16" align="top"> [data anonymization/tokenization](./use_cases/anonymization.md) · <img src="./images/logos/generic-cert.svg" alt="" height="16" align="top"> signature at scale (including secp256k1 in non-FIPS mode)|
|**Cloud**|<img src="./images/logos/amazonwebservices.svg" alt="" height="16" align="top"> [AWS XKS v2](./integrations/cloud_providers/aws/xks.md) · <img src="./images/logos/generic-cloud.svg" alt="" height="16" align="top"> [Azure EKM](./integrations/cloud_providers/azure/ekm.md) · <img src="./images/logos/google.svg" alt="" height="16" align="top"> [Google Workspace CSE](./integrations/cloud_providers/google_workspace_client_side_encryption_cse/getting_started/index.md) · <img src="./images/logos/generic-cloud.svg" alt="" height="16" align="top"> [Microsoft 365 DKE](./integrations/cloud_providers/microsoft_365_double_key_encryption_dke/index.md) · <img src="./images/logos/generic-key.svg" alt="" height="16" align="top"> [Windows CNG KSP](./integrations/cloud_providers/microsoft/windows_cng_ksp.md) · <img src="./images/logos/googlecloud.svg" alt="" height="16" align="top"> [GCP CSEK](./integrations/cloud_providers/google_gcp/csek.md) · <img src="./images/logos/googlecloud.svg" alt="" height="16" align="top"> [GCP CMEK](./integrations/cloud_providers/google_gcp/cmek.md)|
|**Databases**|<img src="./images/logos/oracle.svg" alt="" height="16" align="top"> [Oracle Database TDE](./integrations/databases/oracle_tde.md) · <img src="./images/logos/generic-db.svg" alt="" height="16" align="top"> [Microsoft SQL Server External (EKM)](./integrations/databases/ms_sql_server.md) · <img src="./images/logos/mongodb.svg" alt="" height="16" align="top"> [MongoDB](./integrations/databases/mongodb.md) · <img src="./images/logos/mysql.svg" alt="" height="16" align="top"> [MySQL Enterprise](./integrations/databases/mysql.md) · <img src="./images/logos/postgresql.svg" alt="" height="16" align="top"> [PostgreSQL Percona](./integrations/databases/percona.md) · <img src="./images/logos/scylladb.svg" alt="" height="16" align="top"> [ScyllaDB](./integrations/databases/scylladb.md) · <img src="./images/logos/enterprisedb.svg" alt="" height="16" align="top"> [EDB Postgres Advanced Server TDE](./integrations/databases/edb_postgres_tde.md) · <img src="./images/logos/sap.svg" alt="" height="16" align="top"> [SAP ASE TDE](./integrations/databases/sap_ase_tde.md) · <img src="./images/logos/generic-db.svg" alt="" height="16" align="top"> [IBM Db2 LUW TDE](./integrations/databases/ibm_db2_luw_tde.md) · <img src="./images/logos/generic-db.svg" alt="" height="16" align="top"> [InterSystems IRIS](./integrations/databases/intersystems_iris.md)|
|**Disk encryption**|<img src="./images/logos/generic-lock.svg" alt="" height="16" align="top"> [Veracrypt](./integrations/disk_encryption/veracrypt.md) · <img src="./images/logos/linux.svg" alt="" height="16" align="top"> [LUKS](./integrations/disk_encryption/luks.md) · <img src="./images/logos/generic-lock.svg" alt="" height="16" align="top"> [Cryhod](./integrations/disk_encryption/cryhod.md), all through the [PKCS#11 v3.0 provider module](./integrations/pkcs11_provider.md)|
|**Big Data**|<img src="./images/logos/snowflake.svg" alt="" height="16" align="top"> [Snowflake Native App](./integrations/big_data/snowflake_native_app/index.md) · <img src="./images/logos/apachespark.svg" alt="" height="16" align="top"> <img src="./images/logos/databricks.svg" alt="" height="16" align="top"> [PySpark/Databricks Python UDF](./integrations/big_data/user_defined_function_for_pyspark_databricks_in_python/index.md) for large-scale data encryption|
|**Storage integrations**|<img src="./images/logos/vmware.svg" alt="" height="16" align="top"> [VMware vCenter Trust Key Provider](./integrations/storage/vcenter.md) · <img src="./images/logos/synology.svg" alt="" height="16" align="top"> [Synology DSM](./integrations/storage/synology_dsm.md) · <img src="./images/logos/generic-db.svg" alt="" height="16" align="top"> [VAST Data](./integrations/storage/vast_data.md) · <img src="./images/logos/veeam.svg" alt="" height="16" align="top"> [Veeam Backup & Replication](./integrations/storage/veeam.md) · <img src="./images/logos/dell.svg" alt="" height="16" align="top"> [Dell Data Domain](./integrations/storage/dell_data_domain.md) · <img src="./images/logos/dell.svg" alt="" height="16" align="top"> [Dell SAN storage](./integrations/storage/dell_san_storage.md) · <img src="./images/logos/ceph.svg" alt="" height="16" align="top"> [NFS-Ganesha](./integrations/storage/nfs_ganesha.md)|
|**Container Orchestration**|<img src="./images/logos/kubernetes.svg" alt="" height="16" align="top"> [Kubernetes KMS Provider Plugin](./integrations/kubernetes/index.md) — etcd Secrets encrypted at rest via the KMS v2 API|
|**Infrastructure as Code**|<img src="./images/logos/ansible.svg" alt="" height="16" align="top"> [Ansible collection](./integrations/ansible.md) · <img src="./images/logos/terraform.svg" alt="" height="16" align="top"> <img src="./images/logos/opentofu.svg" alt="" height="16" align="top"> [Terraform / OpenTofu Provider](./integrations/terraform.md) — manage keys, certificates, and access rights as code; published on the [Terraform Registry](https://registry.terraform.io/providers/Cosmian/kms)|
|**Network appliances**|<img src="./images/logos/fortinet.svg" alt="" height="16" align="top"> [FortiGate / FortiOS](./integrations/fortigate.md) · <img src="./images/logos/nginx.svg" alt="" height="16" align="top"> [Nginx](./integrations/network/nginx.md) · <img src="./images/logos/generic-network.svg" alt="" height="16" align="top"> [stunnel](./integrations/network/stunnel.md) · <img src="./images/logos/generic-lb.svg" alt="" height="16" align="top"> [HAProxy](./integrations/network/haproxy.md) (TLS private key held by the KMS via PKCS#11) · <img src="./images/logos/strongswan.svg" alt="" height="16" align="top"> [strongSwan IPsec/IKEv2](./integrations/network/strongswan.md) (peer authentication key held by the KMS via PKCS#11)|
|**Operating system login**|<img src="./images/logos/linux.svg" alt="" height="16" align="top"> [PAM smart-card login with pam_pkcs11](./integrations/os/pam_pkcs11.md) · <img src="./images/logos/generic-key.svg" alt="" height="16" align="top"> [Kerberos PKINIT with an MIT KDC](./integrations/os/kerberos_pkinit.md) (user certificate and private key held by the KMS via PKCS#11)|
|**SSH access**|<img src="./images/logos/generic-terminal.svg" alt="" height="16" align="top"> [OpenSSH](./integrations/openssh.md) · <img src="./images/logos/generic-cert.svg" alt="" height="16" align="top"> [SSH certificates](./integrations/ssh_certificates_and_secret_rotation.md)|
|**Content signing and encryption**|<img src="./images/logos/gnuprivacyguard.svg" alt="" height="16" align="top"> [GnuPG / OpenPGP keys](./integrations/gnupg/openpgp.md) (create, import, export, encrypt, decrypt, sign, verify; non-FIPS builds) · <img src="./images/logos/gnuprivacyguard.svg" alt="" height="16" align="top"> [GnuPG smartcard](./integrations/gnupg/smartcard.md) · <img src="./images/logos/generic-doc.svg" alt="" height="16" align="top"> [release and commit signing](./integrations/gnupg/release_signing.md) (git, apt and RPM signed with a key held by the KMS) · <img src="./images/logos/generic-cert.svg" alt="" height="16" align="top"> [S/MIME email encryption](./integrations/smime.md)|
|**Secrets management**|<img src="./images/logos/generic-key.svg" alt="" height="16" align="top"> [OpenBao auto-unseal and KV store](./integrations/openbao.md) · <img src="./images/logos/generic-doc.svg" alt="" height="16" align="top"> [SOPS](./integrations/sops.md) with Vault Transit or OpenPGP · <img src="./images/logos/vault.svg" alt="" height="16" align="top"> [HashiCorp Vault auto-unseal](./integrations/hashicorp_vault_auto_unseal.md) · <img src="./images/logos/generic-clock.svg" alt="" height="16" align="top"> [External secret rotation](./integrations/external_secret_rotation.md)|
|**Zero Trust M2M**|<img src="./images/logos/generic-shield.svg" alt="" height="16" align="top"> [SPIRE / SPIFFE](./integrations/spire_spiffe.md) · <img src="./images/logos/generic-shield.svg" alt="" height="16" align="top"> [SPIRE KeyManager plugin](./integrations/spire_spiffe_kmip_plugin.md)|
|**KMIP clients and conformance**|<img src="./images/logos/python.svg" alt="" height="16" align="top"> [PyKMIP](./integrations/pykmip.md) · <img src="./images/logos/ovh.svg" alt="" height="16" align="top"> [ovh/kmip-go compliance tests](./integrations/kmip_go.md)|
|**Client libraries**|<img src="./images/logos/python.svg" alt="" height="16" align="top"> [Python client (`cosmian-kms` on PyPI)](./integrations/python_client.md) — asynchronous bindings of the Rust client|
|**Security and standards**|<img src="./images/logos/generic-shield.svg" alt="" height="16" align="top"> [FIPS 140-3](./certifications_and_compliance/fips.md) · <img src="./images/logos/generic-doc.svg" alt="" height="16" align="top"> [KMIP 1.0-2.1 binary and JSON TTLV support](./kmip_support/introduction/index.md) · <img src="./images/logos/generic-key.svg" alt="" height="16" align="top"> [state-of-the-art authentication mechanisms](./configuration/authentication.md) · native compatibility with network appliances such as <img src="./images/logos/fortinet.svg" alt="" height="16" align="top"> [FortiGate / FortiOS](./integrations/fortigate.md)|
|**HSM support**|<img src="./images/logos/generic-hsm.svg" alt="" height="16" align="top"> [Utimaco, SmartCard-HSM/Nitrokey HSM 2, Proteccio, Crypt2pay, AWS CloudHSM, and others](./hsm_support/introduction/index.md), with KMS keys wrapped by HSMs|
|**Operations**|<img src="./images/logos/generic-terminal.svg" alt="" height="16" align="top"> full-featured [CLI and graphical clients](./kms_clients/index.md) · <img src="./images/logos/generic-lb.svg" alt="" height="16" align="top"> [high-availability mode](./installation/high_availability_mode.md) with [cluster coordination](./installation/cluster_coordination.md) · <img src="./images/logos/generic-db.svg" alt="" height="16" align="top"> [automatic database migrations](./installation/upgrading/database_migrations.md) · <img src="./images/logos/generic-cloud.svg" alt="" height="16" align="top"> [confidential cloud deployment](./installation/marketplace_guide.md) · <img src="./images/logos/opentelemetry.svg" alt="" height="16" align="top"> [OpenTelemetry integration](./configuration/logging.md) · <img src="./images/logos/generic-doc.svg" alt="" height="16" align="top"> a redacted [support bundle](./troubleshooting/support_bundle.md) for Eviden support · <img src="./images/logos/openapiinitiative.svg" alt="" height="16" align="top"> [OpenAPI 3.1 spec with Swagger UI](./integrations/openapi.md) for interactive API exploration · <img src="./images/logos/generic-clock.svg" alt="" height="16" align="top"> [scheduled key auto-rotation](./kmip_support/key_rotation/auto_rotation_policy.md) · <img src="./images/logos/generic-network.svg" alt="" height="16" align="top"> [signed CloudEvents webhooks](./configuration/event-notifications.md) for key and certificate lifecycle events|
|**Multi-region deployment**|<img src="./images/logos/generic-network.svg" alt="" height="16" align="top"> [active-active](./configuration/database/multi_region.md) on <img src="./images/logos/postgresql.svg" alt="" height="16" align="top"> PostgreSQL with Spock (asynchronous replication) or on a <img src="./images/logos/mysql.svg" alt="" height="16" align="top"> [MySQL Galera cluster](./configuration/database/multi_region.md#mysql-with-galera) spanning the regions, with local reads and writes in two regions|
|**[Database backends](./configuration/database/configuration.md)**|<img src="./images/logos/sqlite.svg" alt="" height="16" align="top"> SQLite · <img src="./images/logos/postgresql.svg" alt="" height="16" align="top"> PostgreSQL · <img src="./images/logos/mysql.svg" alt="" height="16" align="top"> <img src="./images/logos/mariadb.svg" alt="" height="16" align="top"> MySQL / MariaDB / Percona XtraDB Cluster · <img src="./images/logos/redis.svg" alt="" height="16" align="top"> Redis with Findex|

The **Eviden KMS** is both a Key Management System and a Public Key Infrastructure, with the standard NIST and post-quantum algorithms: see the [supported algorithms](./certifications_and_compliance/cryptographic_algorithms/algorithms.md).

- **High-performance**: Delivers encryption and decryption services at up to **millions of operations per second**,
  with master keys held in a secure HSM-backed environment.
- **Flexible pricing**: Per-CPU pricing with no hidden costs, all connectors are included; deploying any number of
  servers.
- **Runs securely in public clouds**: or zero-trust environments using Eviden VMs available on [Azure, GCP, and AWS marketplaces](https://cosmian.com/marketplaces/). See our [deployment guide](installation/marketplace_guide.md).

![Eviden KMS: clients and integrations, the three KMS functions, HSM and logging](diagrams/index_overview.svg)

## Three-in-one: Key lifecycle management + Encryption oracle + Public key infrastructure

The **Eviden KMS** combines the functions of a Key Management System, an Encryption Oracle, and a Public Key
Infrastructure:

- **Key Management System**: Manages the full key lifecycle, including on-the-fly generation and revocation, including for [connected HSMs](./hsm_support/introduction/index.md).
- **Encryption Oracle**: Provides high-availability, high-scalability encryption and decryption operations at **millions of operations per second** with [HSM-backed security](./hsm_support/introduction/index.md).
- **PKI**: Manages root and intermediate certificates, signs and verifies certificates, and uses public keys for encryption/decryption. Certificates can be exported in various formats (including _PKCS#12_) for applications like
  _S/MIME_ encrypted emails.

The **Eviden KMS** supports all standard NIST cryptographic algorithms as well as advanced post-quantum cryptography algorithms like [Covercrypt](https://github.com/Cosmian/cover_crypt).
See the complete [supported algorithms list](./certifications_and_compliance/cryptographic_algorithms/algorithms.md).

## 🚀 Quick start

Run a development server on `http://localhost:9998` (unauthenticated, for development only):

```sh
docker run -p 9998:9998 -e KMS_INSECURE_ALLOW_UNAUTHENTICATED=true --name kms ghcr.io/cosmian/kms:latest
```

Then follow the [quick start](./quick_start.md) to create keys and encrypt files with the `ckms` CLI, and the [installation guide](./installation/installation_getting_started.md) for packages and production setups.

## 🔒 Security & Compliance

[FIPS 140-3](./certifications_and_compliance/fips.md) mode by default · [SBOM](./certifications_and_compliance/audit/sbom.md) · [CBOM](./certifications_and_compliance/audit/cbom.md) · [cryptographic inventory](./certifications_and_compliance/audit/cryptographic_inventory.md) · reproducible [Nix builds](https://github.com/Cosmian/kms/blob/develop/nix/README.md) · [OpenTelemetry metrics](https://github.com/Cosmian/kms/blob/develop/monitoring/OTLP_METRICS.md).

The KMS is developed in Rust, a memory safe language, with the source code available on [GitHub](https://github.com/Cosmian/kms), and 100% developed in the European Union.

## 🔐 HSM support

![HSM support: the Eviden KMS safe at the center of a galaxy of supported HSMs](./images/hsm_support_galaxy.svg)

The [HSM support](./hsm_support/introduction/index.md) section of the documentation has the setup guide of each HSM.

## 🔗 Integrations

The table at the top links each integration to its guide. The [integrations overview](./integrations/index.md) gives, for each one, the cloud delegation model or the KMIP version, and its status.

## 📋 KMIP support

Eviden KMS implements KMIP 1.0 to 2.1, in binary and JSON TTLV. The [KMIP support summary](./kmip_support/support.md) lists, for each KMIP version, the supported operations and attributes, the Baseline profile compliance and the deviations from the specification.

## 🗄️ Repository content

[REPOSITORY.md](https://github.com/Cosmian/kms/blob/develop/REPOSITORY.md) describes the binaries, crates and top-level directories of this repository, and how to build, test and run the KMS from source: GLIBC, Alpine and OpenSSL prerequisites, feature flags, Linux, macOS and Windows builds, packaging, test databases and server parameters.

## ☁️ Use the KMS inside a Cosmian VM on SEV/TDX

See the [Marketplace guide](./installation/marketplace_guide.md) for more details about Cosmian VM. Cosmian VM images are available on the [Azure, GCP, and AWS marketplaces](https://cosmian.com/marketplaces/).

## 🏷️ Releases

All releases can be found in the public URL [package.cosmian.com](https://package.cosmian.com/kms/).

The **Eviden KMS** is available as:

- Linux packages: [Debian](https://package.cosmian.com/kms/5.31.0/deb/) or [RPM](https://package.cosmian.com/kms/5.31.0/rpm/)
- Windows installer: [Windows](https://package.cosmian.com/kms/5.31.0/windows/)
- macOS installer: [macOS](https://package.cosmian.com/kms/5.31.0/dmg/)
- Docker: [Standard image](https://github.com/Cosmian/kms/pkgs/container/kms) and [FIPS image](https://github.com/Cosmian/kms/pkgs/container/kms)

## 📈 Benchmarks

Benchmark results are published in the Benchmarks section of the documentation: the [software baseline](./benchmarks/ckms_bench/report.md), [PKCS#11 with software crypto](./benchmarks/ckms_bench_pkcs11/report.md), the [Trustway Proteccio](./benchmarks/proteccio_hsms.md) and [Trustway Crypt2Pay](./benchmarks/crypt2pay_hsms.md) HSMs, and [CPU scaling and flamegraphs](./benchmarks/cpu_scaling.md).

## 🤝 Community & Support

- Docs: `documentation/` and online docs at <https://docs.cosmian.com/key_management_system/>
- Issues: use GitHub Issues to report bugs and request features
- Contributing: see [`CONTRIBUTING.md`](https://github.com/Cosmian/kms/blob/develop/CONTRIBUTING.md)
- Security disclosures: see [`SECURITY.md`](https://github.com/Cosmian/kms/blob/develop/SECURITY.md)
- License: see [`LICENSE`](https://github.com/Cosmian/kms/blob/develop/LICENSE)

## 🖥️ Web UI

The KMS ships a built-in Web UI for administration and operations, the graphical counterpart of the [`ckms` CLI](./kms_clients/index.md).

![KMS WebUI](./images/kms-ui.png)

The UI supports client certificate and OIDC token authentication, and can be [fully customized](./configuration/ui_branding.md) to match your organization's branding.

The [KMS CLI](./kms_clients/index.md) provides a powerful command-line interface for managing the server, handling keys, and performing encryption/decryption operations. It features integrated help and is available for multiple operating systems.

The **[KMS CLI](./kms_clients/index.md)** is packaged as:

- [Debian](https://package.cosmian.com/kms/5.31.0/deb/) or [RPM](https://package.cosmian.com/kms/5.31.0/rpm/) package
- [Pre-built binaries](https://package.cosmian.com/kms/) for Linux, Windows, and macOS
