# CSEK (Customer Supplied Encryption Keys)

To use [Customer Supplied Encryption Keys](https://cloud.google.com/docs/security/encryption/customer-supplied-encryption-keys),
follow the general instructions on
using [RSA wrapping keys](https://cloud.google.com/compute/docs/disks/customer-supplied-encryption?hl=en#rsa-encryption).

![Google CSEK: Google certificate imported in Eviden KMS, wrapped CSEK exported](diagrams/csek_overview.svg)

![Google CSEK: wrap a symmetric key with the Google certificate and encode it](diagrams/csek_wrap-flow.svg)

## Generate a symmetric key in Eviden KMS

This is the symmetric key that will be used as the CSEK.

```shell
ckms sym keys create  --number-of-bits 256 CSEK_Sym_Key

The symmetric key was successfully generated.
          Unique identifier: CSEK_Sym_Key
```

## Download the Google CSEK Certificate and extract the RSA wrapping key

Download the certificate

```shell
curl  https://cloud-certs.storage.googleapis.com/google-cloud-csek-ingress.pem > test_data/cse/google-cloud-csek-ingress.pem
```

## Import the certificates in Eviden KMS

Name it `google_csek` on import.

```shell
ckms certificates import --format pem test_data/cse/google-cloud-csek-ingress.pem google_csek

The certificate in the PEM file was successfully imported!
          Unique identifier: google_csek
````

## Export the wrapped CSEK Symmetric Key

The key must be wrapped using CKM_RSA_PKCS_OAEP with a SHA1 digest.

The export function will automatically recover the wrapping public key from the certificate and perform the key
wrapping.

```shell
 ckms rsa keys export --key-id CSEK_Sym_Key --wrap-key-id google_csek \
 --wrapping-algorithm rsa-oaep-sha1 --key-format raw wrapped_key.bin

The key CSEK_Sym_Key of type SymmetricKey was exported to "wrapped_key.bin"
          Unique identifier: CSEK_Sym_Key
```

Note 1: Make sure you use `rsa-oaep-sha1` to force the SHA1 digest.
Note 2: The wrapped key should be 2048 bits (256 bytes) long.

## Convert the wrapped CSEK Symmetric Key to base64

```shell
cat wrapped_key.bin | base64

BtE+r06qy4isyfMR29n5uGSPj1qbOQTA42nxVJ...Hw==
```
