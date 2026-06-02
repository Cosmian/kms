//! Reader for objects stored with a `KMIP3:` prefix.
//!
//! Objects are written as raw `kmip_2_1::Object` JSON. Rows written by KMIP 3.0 previews
//! carry the 6-byte ASCII prefix `KMIP3:` followed by the JSON of a `kmip_3_0::Object`;
//! they are converted back to `kmip_2_1` on read.
//!
//! Nothing is written through the 3.0 types: the conversion is not lossless for fields that
//! only exist in `kmip_2_1` (such as `RotateAutomatic`), so storing 3.0 JSON would silently
//! drop them. The KMIP 3.0 wire types are converted at the protocol boundary only.

use cosmian_kmip::{kmip_2_1::kmip_objects::Object, kmip_3_0};

use crate::error::{DbError, DbResult};

/// 6-byte ASCII prefix of KMIP 3.0 serialized records.
const KMIP3_PREFIX: &str = "KMIP3:";

/// Deserialize an object column into a `kmip_2_1::Object`.
///
/// - `KMIP3:` prefix: parse the rest as `kmip_3_0::Object` and convert it.
/// - no prefix: parse directly as `kmip_2_1::Object`.
pub(crate) fn deserialize_object(raw: &str) -> DbResult<Object> {
    let Some(v3_json) = raw.strip_prefix(KMIP3_PREFIX) else {
        return serde_json::from_str(raw)
            .map_err(|e| DbError::DatabaseError(format!("failed deserializing Object: {e}")));
    };
    let v3: kmip_3_0::kmip_objects::Object = serde_json::from_str(v3_json)
        .map_err(|e| DbError::DatabaseError(format!("failed deserializing Object 3.0: {e}")))?;
    v3.try_into()
        .map_err(|e| DbError::DatabaseError(format!("failed converting Object 3.0→2.1: {e}")))
}

#[cfg(test)]
#[expect(
    clippy::field_reassign_with_default,
    reason = "tests set attributes field by field"
)]
mod tests {
    use cosmian_kmip::kmip_2_1::{
        kmip_attributes::Attributes, kmip_types::CryptographicAlgorithm,
        requests::create_symmetric_key_kmip_object,
    };

    use super::*;

    fn symmetric_key() -> Object {
        let mut attrs = Attributes::default();
        attrs.cryptographic_algorithm = Some(CryptographicAlgorithm::AES);
        create_symmetric_key_kmip_object("cosmian", &[0xCC; 32], &attrs).expect("create object")
    }

    #[test]
    fn reads_raw_2_1_json() {
        let obj = symmetric_key();
        let json = serde_json::to_string(&obj).expect("serialize");
        assert_eq!(deserialize_object(&json).expect("deserialize"), obj);
    }

    #[test]
    fn reads_kmip3_prefixed_json() {
        let obj = symmetric_key();
        let v3: kmip_3_0::kmip_objects::Object = obj.clone().try_into().expect("2.1→3.0");
        let json = format!(
            "{KMIP3_PREFIX}{}",
            serde_json::to_string(&v3).expect("serialize 3.0")
        );
        assert_eq!(deserialize_object(&json).expect("deserialize"), obj);
    }
}
