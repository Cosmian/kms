//! Python views of KMIP responses.

use cosmian_kms_client::kmip_2_1::{
    kmip_data_structures::KeyBlock,
    kmip_objects::Object,
    kmip_operations::{EncryptResponse, GetResponse},
};
use pyo3::{exceptions::PyException, prelude::*, types::PyBytes};

/// A KMIP object returned by `KmsClient.get_object` or `KmsClient.export_object`.
#[pyclass(frozen)]
pub struct KmsObject(pub GetResponse);

#[pymethods]
impl KmsObject {
    /// The unique identifier of the object.
    fn unique_identifier(&self) -> String {
        self.0.unique_identifier.to_string()
    }

    /// The KMIP object type, e.g. `SymmetricKey`, `PrivateKey`, `PublicKey`, `Certificate`.
    fn object_type(&self) -> String {
        self.0.object_type.to_string()
    }

    /// The key bytes as stored or as exported (DER for asymmetric keys, e.g. PKCS#8 / SPKI with
    /// `export_object(..., "PKCS8")`), or the DER certificate for a certificate.
    /// Raises for a wrapped key or a Transparent key format.
    fn key_block<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        if let Object::Certificate(certificate) = &self.0.object {
            return Ok(PyBytes::new(py, &certificate.certificate_value));
        }
        let key_bytes = self
            .0
            .object
            .key_block()
            .and_then(KeyBlock::key_bytes_ref)
            .map_err(|e| PyException::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, key_bytes))
    }
}

/// The result of an encryption: ciphertext, nonce and authentication tag.
#[pyclass(frozen)]
pub struct KmsEncryptResponse(pub EncryptResponse);

#[pymethods]
impl KmsEncryptResponse {
    /// The unique identifier of the key used.
    fn unique_identifier(&self) -> String {
        self.0.unique_identifier.to_string()
    }

    /// The ciphertext.
    fn data<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.0.data.as_ref().map_or(&[][..], AsRef::as_ref))
    }

    /// The IV / counter / nonce to supply to `decrypt` (empty when the cipher has none).
    fn iv_counter_nonce<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(
            py,
            self.0
                .i_v_counter_nonce
                .as_ref()
                .map_or(&[][..], AsRef::as_ref),
        )
    }

    /// The authenticated-encryption tag to supply to `decrypt` (empty when the cipher has none).
    fn authenticated_encryption_tag<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(
            py,
            self.0
                .authenticated_encryption_tag
                .as_ref()
                .map_or(&[][..], AsRef::as_ref),
        )
    }
}
