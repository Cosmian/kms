# HSM Support

The Eviden KMS can be configured to use HSMs to store and manage keys and create KMS keys
wrapped by the HSM keys.
This provides the best of both worlds: the security of an HSM at rest and the scalability of a KMS at runtime.

The Eviden KMS natively integrates with
the [Thales Luna Network HSM](../luna.md),
the [Proteccio](https://eviden.com/solutions/digital-security/data-encryption/trustway-proteccio-nethsm/),
the [Crypt2pay](../crypt2pay.md),
the [Utimaco general purpose](https://utimaco.com/),
the [Smartcard HSM](https://www.smartcard-hsm.com/features.html),
the [Kryoptic PKCS#11 v3.0 software token](https://github.com/latchset/kryoptic),
the [Idemia Sphere simulator](../idemia_sphere.md),
the [AWS CloudHSM](https://aws.amazon.com/cloudhsm/),
the [GCP Cloud HSM](../gcp_cloud_hsm.md),
the [Azure Cloud HSM](../azure_cloud_hsm.md),
and any HSM that has a standard PKCS#11 interface such as [SoftHSMv2](https://github.com/softhsm/SoftHSMv2).

![Applications use the scalable KMS; keys at rest stay wrapped by the HSM](diagrams/index_overview.svg)

## Integration Workflow

![Two KMS instances and three applications: the HSM wraps the KMS keys](diagrams/index_integration-workflow.svg)

## Main use case and benefits

Aside from providing a single interface to manage both KMS and HSM keys, the main use case for HSM support is to host keys in the KMS that
are [wrapped by keys stored in the HSM](../hsm_operations.md#creating-a-kms-key-wrapped-by-an-hsm-key).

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

#### At Runtime

Encryption and decryption requests from applications are processed by the KMS, which first unwraps
the keys stored in the KMS database using the keys stored in the HSM. Contrary to the HSM, the KMS is a highly
scalable and performant system that can handle a large number of requests concurrently.
The unwrapped key is then cached in the KMS memory, so later requests skip the HSM until the cache entry expires
(see [The Unwrapped Objects Cache](../hsm_operations.md#the-unwrapped-objects-cache)).

![Runtime request: the KMS unwraps its key with the HSM key](diagrams/index_runtime-unwrap.svg)
