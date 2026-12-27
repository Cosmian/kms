// Copyright 2024 Cosmian Tech SAS
// Changes made to the original code are
// licensed under the Business Source License version 1.1.
//
// Original code:
// Copyright 2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use openssl::{bn::BigNumContext, ec::PointConversionForm, pkey::PKey};
use zeroize::Zeroizing;

use crate::{
    ModuleError, ModuleResult,
    traits::{KeyAlgorithm, KeyProtection, SignatureAlgorithm},
};

/// Uncompressed SEC1 point (`04 ‖ x ‖ y`) of the public half of an EC private key given as
/// PKCS#8 (or SEC1) DER. OpenSSL recomputes the point when the DER omits it.
///
/// # Errors
/// The DER is not an EC private key, or its curve is not the curve of `algorithm`.
pub fn ec_point_from_pkcs8(der: &[u8], algorithm: KeyAlgorithm) -> ModuleResult<Vec<u8>> {
    let ec_key = PKey::private_key_from_der(der)
        .and_then(|pkey| pkey.ec_key())
        .map_err(|e| ModuleError::Cryptography(format!("not an EC private key: {e}")))?;
    let group = ec_key.group();
    if group.curve_name() != Some(algorithm.nid()) {
        return Err(ModuleError::Cryptography(format!(
            "EC private key curve {:?} does not match the key algorithm {algorithm:?}",
            group.curve_name()
        )));
    }
    let mut ctx = BigNumContext::new().map_err(|e| ModuleError::Cryptography(e.to_string()))?;
    ec_key
        .public_key()
        .to_bytes(group, PointConversionForm::UNCOMPRESSED, &mut ctx)
        .map_err(|e| ModuleError::Cryptography(e.to_string()))
}

pub trait PrivateKey: Send + Sync {
    /// The unique identifier of the key (in the KMS)
    fn remote_id(&self) -> &str;

    fn sign(&self, algorithm: &SignatureAlgorithm, data: &[u8]) -> ModuleResult<Vec<u8>>;

    /// Returns the algorithm of the key; will fail if only the remote part is known
    fn algorithm(&self) -> KeyAlgorithm;

    /// Return the key size in bits
    fn key_size(&self) -> usize;

    /// Sensitive/extractable attributes of the key in the KMS (drive `CKA_SENSITIVE`,
    /// `CKA_EXTRACTABLE` and whether `CKA_VALUE` may be returned).
    fn protection(&self) -> KeyProtection {
        KeyProtection::default()
    }

    /// Return the DER bytes of the private key
    /// This is a lazy loaded value
    fn pkcs8_der_bytes(&self) -> ModuleResult<Zeroizing<Vec<u8>>>;

    /// Return the RSA public exponent if the key is an RSA key
    /// In big endian
    fn rsa_public_exponent(&self) -> ModuleResult<Vec<u8>>;

    /// Uncompressed SEC1 point of the matching public key, served as `CKA_EC_POINT` on
    /// `CKK_EC` private keys: out of the PKCS#11 spec, but OpenSSL's `pkcs11-provider` reads
    /// it to load the key. The default derives it from the private key material; override it
    /// when the public key is reachable, so that no private key export is needed.
    fn ec_point(&self) -> ModuleResult<Vec<u8>> {
        ec_point_from_pkcs8(&self.pkcs8_der_bytes()?, self.algorithm())
    }
}
