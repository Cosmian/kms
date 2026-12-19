# Snowflake Native App for Large-Scale Data Encryption

Eviden offers a Snowflake Native App that seamlessly integrates with the Eviden KMS to provide robust encryption and
decryption capabilities directly within your Snowflake environment. This solution builds upon
the [Python UDF library](../user_defined_function_for_pyspark_databricks_in_python/index.md) to deliver enterprise-grade cryptographic operations at scale.

The Native App exposes dedicated `encrypt` and `decrypt` functions that can be called directly from Snowflake SQL
queries, allowing you to implement column-level encryption without modifying your existing data workflows.

![Snowflake Native App calls the Eviden KMS to encrypt and decrypt columns](diagrams/index_overview.svg)

You can find the Snowflake Native App on [GitHub](https://github.com/Cosmian/kms_snowflake_native_app/), where
comprehensive documentation covers deployment procedures, configuration options, and usage examples to help you get
started quickly.
