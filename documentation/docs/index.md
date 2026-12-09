# Eviden KMS

!!! warning "Warning"

    Cosmian has become part of [Eviden](https://eviden.com/). The Cosmian KMS is now the **Eviden KMS**.

The **Eviden KMS** is a high-performance, [**source available**](https://github.com/Cosmian/kms), [**FIPS 140-3 compliant**](./certifications_and_compliance/fips.md) server application written in [**Rust**](https://www.rust-lang.org/) with unique capabilities.

![Eviden KMS: clients and integrations, the three KMS functions, HSM and logging](diagrams/index_overview.svg)

## High-scale, secure encryption, anywhere

- **High-performance**: Delivers encryption and decryption services at up to **millions of operations per second**,
  with master keys held in a secure HSM-backed environment.
- **Flexible pricing**: Per-CPU pricing with no hidden costs, all connectors are included; deploying any number of
  servers.
- **Runs securely in public clouds**: or zero-trust environments using Eviden VMs available on [Azure, GCP, and AWS marketplaces](https://cosmian.com/marketplaces/). See our [deployment guide](installation/marketplace_guide.md).

## Standards' compliance

- [FIPS 140-3](./certifications_and_compliance/fips.md) mode
- KMIP support (versions 1.0-1.4, 2.0-2.1) in both binary and JSON formats - see [KMIP documentation](./kmip_support/introduction/index.md).
- [HSM support](./hsm_support/introduction/index.md) for Trustway Proteccio & Crypt2Pay, Utimaco general purpose, Nitrokey HSM 2, Smartcard HSMs, etc. with KMS keys wrapped by the HSM.
- Developed in Rust, a memory safe language, with the source code available on [GitHub](https://github.com/Cosmian/kms).
- 100% developed in the European Union.

## Modern technology

- [Source Available](https://github.com/Cosmian/kms) server application written in [Rust](https://www.rust-lang.org/)
- Full-featured [Web UI](#user-interface) with client [command line and graphical interface](kms_clients/index.md)
- Advanced [authentication mechanisms](./configuration/authentication.md)
- [High-availability mode](installation/high_availability_mode.md) with simple horizontal scaling
- Multi-language client support: Python, JavaScript, Dart, Rust, C/C++, and Java (see the `cloudproof` libraries on [Cosmian GitHub](https://github.com/Cosmian))
- Advanced logging with [OpenTelemetry](https://opentelemetry.io/)

## Integrations

- **Cloud integrations**:
    - [Azure BYOK](./integrations/cloud_providers/azure/byok.md) and [Azure EKM](./integrations/cloud_providers/azure/ekm.md)
    - [GCP CSEK](./integrations/cloud_providers/google_gcp/csek.md) and [Google CMEK](./integrations/cloud_providers/google_gcp/cmek.md)
    - [AWS BYOK](./integrations/cloud_providers/aws/byok.md), [AWS XKS](./integrations/cloud_providers/aws/xks.md) and [AWS Fargate](./integrations/cloud_providers/aws/fargate.md)
- **Workplace security**:
    - [Google Workspace Client Side Encryption (CSE)](./integrations/cloud_providers/google_workspace_client_side_encryption_cse/getting_started/index.md)
    - [Microsoft 365 Double Key Encryption (DKE)](./integrations/cloud_providers/microsoft_365_double_key_encryption_dke/index.md)
- **Transparent data encryption**:
    - [Oracle Database TDE](./integrations/databases/oracle_tde.md)
    - [MongoDB](./integrations/databases/mongodb.md)
    - [Mysql Enterprise](./integrations/databases/mysql.md)
    - [Microsoft SQL Server External (EKM)](./integrations/databases/ms_sql_server.md)
    - [PostgreSQL (Percona)](./integrations/databases/percona.md)
    - [ScyllaDB](./integrations/databases/scylladb.md)
    - [EDB Postgres Advanced Server TDE](./integrations/databases/edb_postgres_tde.md)
    - [SAP ASE TDE](./integrations/databases/sap_ase_tde.md)
    - [IBM Db2 LUW TDE](./integrations/databases/ibm_db2_luw_tde.md)
    - [InterSystems IRIS](./integrations/databases/intersystems_iris.md)
- **Disk encryption**:
    - [Veracrypt](./integrations/disk_encryption/veracrypt.md)
    - [LUKS](./integrations/disk_encryption/luks.md)
    - [Cryhod](./integrations/disk_encryption/cryhod.md)
- **Storage encryption**:
    - [VMware](./integrations/storage/vcenter.md)
    - [Veeam Backup & Replication](./integrations/storage/veeam.md)
    - [Synology DSM](./integrations/storage/synology_dsm.md)
    - [Dell Data Domain](./integrations/storage/dell_data_domain.md)
    - [Dell SAN storage](./integrations/storage/dell_san_storage.md)
    - [NFS-Ganesha (CephFS fscrypt)](./integrations/storage/nfs_ganesha.md)
- **Big Data**:
    - [Snowflake](./integrations/big_data/snowflake_native_app/index.md)
    - [Databricks, Spark,.. UDFs](./integrations/big_data/user_defined_function_for_pyspark_databricks_in_python/index.md)
- **Infrastructure as Code**:
    - [Terraform / OpenTofu Provider](./integrations/terraform.md) — manage keys, certificates, and access rights as code ([Terraform Registry](https://registry.terraform.io/providers/Cosmian/kms))
- **Network appliances**:
    - [FortiGate / FortiOS](./integrations/fortigate.md)
- **SSH access**:
    - [OpenSSH](./integrations/openssh.md)
    - [SSH certificates](./integrations/ssh_certificates_and_secret_rotation.md)
- **Content signing and encryption**:
    - [GnuPG: OpenPGP keys](./integrations/gnupg/openpgp.md) — OpenPGP (RFC 4880 / RFC 9580 v4) key create, import, export, encrypt, decrypt, sign and verify via KMIP `PGPKey` objects (non-FIPS builds) — and [GnuPG smartcard (gnupg-pkcs11-scd)](./integrations/gnupg/smartcard.md)
    - [S/MIME email encryption](./integrations/smime.md)
- **Secrets management**:
    - [OpenBao auto-unseal and KV store](./integrations/openbao.md)
    - [HashiCorp Vault auto-unseal](./integrations/hashicorp_vault_auto_unseal.md)
    - [External secret rotation](./integrations/external_secret_rotation.md)
- **Zero Trust M2M**:
    - [SPIRE / SPIFFE (Zero-Trust M2M)](./integrations/spire_spiffe.md)
- **KMIP clients and conformance**:
    - [PyKMIP](./integrations/pykmip.md)
    - [KMIP compliance tests (ovh/kmip-go)](./integrations/kmip_go.md)
- **HSM integrations**:
    - [Trustway Proteccio](./hsm_support/proteccio.md) and [Crypt2Pay](./hsm_support/crypt2pay.md)
    - [Utimaco](./hsm_support/utimaco.md)
    - [Nitrokey HSM 2 / SmartCard HSMs](./hsm_support/sc_hsm.md)

## Three-in-one: Key lifecycle management + Encryption oracle + Public key infrastructure

The **Eviden KMS** combines the functions of a Key Management System, an Encryption Oracle, and a Public Key
Infrastructure:

- **Key Management System**: Manages the full key lifecycle, including on-the-fly generation and revocation, including for [connected HSMs](./hsm_support/introduction/index.md).
- **Encryption Oracle**: Provides high-availability, high-scalability encryption and decryption operations at **millions of operations per second** with [HSM-backed security](./hsm_support/introduction/index.md).
- **PKI**: Manages root and intermediate certificates, signs and verifies certificates, and uses public keys for encryption/decryption. Certificates can be exported in various formats (including _PKCS#12_) for applications like
  _S/MIME_ encrypted emails.

The **Eviden KMS** supports all standard NIST cryptographic algorithms as well as advanced post-quantum cryptography algorithms like [Covercrypt](https://github.com/Cosmian/cover_crypt).
See the complete [supported algorithms list](./certifications_and_compliance/cryptographic_algorithms/algorithms.md).

## Deployment options

The **Eviden KMS** is available as:

- Linux packages: [Debian](https://package.cosmian.com/kms/5.30.0/deb/) or [RPM](https://package.cosmian.com/kms/5.30.0/rpm/)
- Windows installer: [Windows](https://package.cosmian.com/kms/5.30.0/windows/)
- macOS installer: [macOS](https://package.cosmian.com/kms/5.30.0/dmg/)
- Docker: [Standard image](https://github.com/Cosmian/kms/pkgs/container/kms) and [FIPS image](https://github.com/Cosmian/kms/pkgs/container/kms)

## User Interface

The **Eviden KMS** includes an intuitive graphical user interface (GUI) with support for client certificate and OIDC
token authentication.

![Eviden KMS UI](./images/kms-ui.png)

The UI can be [fully customized](./configuration/ui_branding.md) to match your organization's branding.

## Client CLI

The [KMS CLI](kms_clients/index.md) provides a powerful command-line interface for managing the server, handling keys, and performing encryption/decryption operations. It features integrated help and is available for multiple operating systems.

The **[KMS CLI](kms_clients/index.md)** is packaged as:

- [Debian](https://package.cosmian.com/kms/5.30.0/deb/) or [RPM](https://package.cosmian.com/kms/5.30.0/rpm/) package
- [Pre-built binaries](https://package.cosmian.com/kms/) for Linux, Windows, and macOS
