# HSM Support

The Eviden KMS can be configured to use HSMs to store and manage keys and create KMS keys
wrapped by the HSM keys.
This provides the best of both worlds: the security of an HSM at rest and the scalability of a KMS at runtime.

The Eviden KMS natively integrates with
the [Thales Luna Network HSM](../luna.md),
the [Proteccio](../proteccio.md),
the [Crypt2pay](../crypt2pay.md),
the [Utimaco general purpose](../utimaco.md),
the [Smartcard HSM](../sc_hsm.md),
the [Kryoptic PKCS#11 v3.0 software token](../kryoptic.md),
the [Idemia SPHERE](../idemia_sphere.md),
the [AWS CloudHSM](../aws_cloudhsm.md),
the [GCP Cloud HSM](../gcp_cloud_hsm.md),
the [Azure Cloud HSM](../azure_cloud_hsm.md),
and [any HSM that has a standard PKCS#11 interface](../other_hsms.md) such as [SoftHSMv2](../softhsm2.md).

![Applications use the scalable KMS; keys at rest stay wrapped by the HSM](diagrams/index_overview.svg)

## What the KMS does with an HSM

- **Connecting an HSM**: the setup page of your model (list above), the [algorithms supported by each HSM model](../algorithm_support.md), [PKCS#11 v2.40 and v3.0 compatibility](../hsm_pkcs11_compatibility.md) and [connecting several HSMs](../multi_hsm.md).
- **Keys stored in the HSM**: create, authorize, use, tag and rotate keys that never leave the HSM; see [Keys stored in the HSM](../hsm_operations.md).
- **Protecting KMS keys with an HSM key**: keep the keys of the KMS database wrapped by an HSM key; see [Protecting KMS keys with an HSM key](../hsm_wrapping.md).

## Integration Workflow

![Two KMS instances and three applications: the HSM wraps the KMS keys](diagrams/index_integration-workflow.svg)

## Main use case and benefits

Aside from providing a single interface to manage both KMS and HSM keys, the main use case for HSM support is to host keys in the KMS that
are [wrapped by keys stored in the HSM](../hsm_wrapping.md).

This combination provides the best of both worlds:

- the **scalability** and performance of the KMS **at runtime** to answer a large number of requests concurrently,
- and the **hardware security** of the HSM **at rest**, which may be a compliance requirement in some industries.

Typical use cases include:

- securing workplace applications such as [MS 365](https://www.microsoft.com/en-us/microsoft-365)
  or [Google Workspace](https://workspace.google.com),
  where concurrent requests from potentially a large number of users need to be processed quickly,
- securing big data applications such as
  Hadoop/Spark, [Snowflake](https://snowflake.com), [Databricks](https://databricks.com), where a large number of
  encryption and decryption requests need to be processed on the fly for each request.

### At Rest

KMS keys are stored in the KMS database in a wrapped form, and the wrapping key is stored in the HSM. This
provides an additional layer of security for the keys stored in the KMS, since the keys stored in the HSM are protected
by the HSM's hardware security mechanisms, and benefit from the HSM certifications.

### At Runtime

Encryption and decryption requests from applications are processed by the KMS, which first unwraps
the keys stored in the KMS database using the keys stored in the HSM. Contrary to the HSM, the KMS is a highly
scalable and performant system that can handle a large number of requests concurrently.
The unwrapped key is then cached in the KMS memory, so later requests skip the HSM until the cache entry expires
(see [The Unwrapped Objects Cache](../hsm_unwrapped_cache.md)).

![Runtime request: the KMS unwraps its key with the HSM key](diagrams/index_runtime-unwrap.svg)
