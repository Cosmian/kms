//! Python bindings (`cosmian_kms`) of the Cosmian KMS REST client.
//!
//! Every KMS operation is an `async` Python method backed by the Tokio runtime of
//! `pyo3-async-runtimes`; objects are referenced by unique identifier (`str`) or by tags
//! (`List[str]`).

mod client;
mod object;

use pyo3::prelude::*;

/// The `cosmian_kms` Python module.
#[pymodule]
fn cosmian_kms(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<client::CertificateOptions>()?;
    m.add_class::<client::KmsClient>()?;
    m.add_class::<client::SignatureOptions>()?;
    m.add_class::<object::KmsObject>()?;
    m.add_class::<object::KmsEncryptResponse>()?;
    Ok(())
}
