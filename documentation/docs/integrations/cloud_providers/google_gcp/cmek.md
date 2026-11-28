# CMEK (Customer Managed Encryption Keys)

To import a Customer Managed Encryption Key in the Google KMS, follow the
instructions [on Google documentation](https://docs.cloud.google.com/kms/docs/importing-a-key) related to importing
a manually wrapped key.

![Google CMEK: import job wrapping key, symmetric key wrapped by Eviden KMS](diagrams/cmek_overview.svg)

![Google CMEK: import a symmetric key wrapped by Eviden KMS into Google Cloud KMS](diagrams/cmek_import-flow.svg)

## Prepare the symmetric key and wrapping key in Google Cloud KMS

Using the Google Console, first create a key in an existing Cloud KMS key ring.

![Create a key in an existing Cloud KMS key ring](./cmek_create_key.png)

Click `Continue` and select `Imported Key`

![Select Imported Key](./cmek_import_key.png)

Then click `Create`

In the `Select Import Job` dropdown, select `Create Import Job`

![Create Import Job](./cmek_create_import_job.png)

Select `4096 bit RSA -OAEP Padding - SHA256 digest + 256 bit AES-KWP` as import method
then click `Create`

Then click `Download wrapping key`

![Download the wrapping key](./cmek_download_wrapping_key.png)

The key will be downloaded as a PKCS#8 PEM named `ImportWith4096RsaAesKeyWrapSha256.pem`

## Create a symmetric key in Eviden KMS

This is the symmetric key that will be wrapped by the Google wrapping key and imported in the Google KMS.

```shell
ckms sym keys create  --number-of-bits 256 CMEK_Sym_Key

The symmetric key was successfully generated.
          Unique identifier: CMEK_Sym_Key
```

## Import the wrapping key in Eviden KMS

```shell
ckms rsa keys import --key-format pem --key-usage encrypt --key-usage wrap-key \
ImportWith4096RsaAesKeyWrapSha256.pem CMEK_Wrapping_Key

The PublicKey in file ImportWith4096RsaAesKeyWrapSha256.pem was imported with id: CMEK_Wrapping_Key
          Unique identifier: CMEK_Wrapping_Key
```

## Export the symmetric key wrapped by the wrapping key from Eviden KMS

```shell
ckms sym keys export --key-id CMEK_Sym_Key --wrap-key-id CMEK_Wrapping_Key \
 --key-format raw --wrapping-algorithm rsa-aes-key-wrap wrapped_key.bin

The key CMEK_Sym_Key of type SymmetricKey was exported to "wrapped_key.bin"
          Unique identifier: CMEK_Sym_Key
```

Note 1: The `rsa-aes-key-wrap` wrapping algorithm uses the SHA256 digest.

Note 2: the wrapped key should be 552 bytes (4416 bits) long:

* 4096 bits (RSA key length) +
* 256 bits (Symmetric key length) +
* 64 bits of AES KWP overhead.

## Import the wrapped key in Google Cloud KMS

![Import the wrapped key in Google Cloud KMS](./cmek_import_wrapped_key.png)

The key should now be available in the Google Cloud KMS.

![The key should now be available in the Google Cloud KMS](./cmek_key_available.png)

## Automated testing

The entire Eviden KMS side of this workflow (steps 2–4) is covered by the
script `.mise/scripts/test_gcp_cmek.sh`. It uses the test wrapping key at
`test_data/google_cmek/Import_RSA_AES_WRAP.pem` and can be executed via:

```shell
mise run test:gcp_cmek --variant non-fips
```
