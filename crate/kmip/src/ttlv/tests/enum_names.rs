//! Names of the KMIP enumeration variants as persisted in `objects.attributes` and
//! shown to users (`IntoStaticStr` / `Display`): accepting more spellings on input must
//! never change them (N-1 database compatibility).

use strum::IntoEnumIterator;

use crate::{
    kmip_0::kmip_types as k0,
    kmip_1_4::kmip_types as k14,
    kmip_2_1::{kmip_objects as k21_obj, kmip_operations as k21_ops, kmip_types as k21},
};

/// `<module>::<Enum> <code> <IntoStaticStr name>`, one line per variant, generated with the
/// `non-fips` feature (a FIPS build has fewer variants, all of them listed here).
const GOLDEN: &str = include_str!("enum_names.golden");

#[test]
fn enum_names_are_unchanged() {
    let mut actual = Vec::new();
    macro_rules! names {
        ($($module:ident :: $ty:ident),+ $(,)?) => {
            $(
                for variant in $module::$ty::iter() {
                    actual.push(format!(
                        "{}::{} {:#010x} {}",
                        stringify!($module),
                        stringify!($ty),
                        u32::from(variant),
                        <&'static str>::from(variant)
                    ));
                }
            )+
        };
    }
    names!(
        k0::TicketType,
        k0::AsynchronousIndicator,
        k0::AttestationType,
        k0::HashingAlgorithm,
        k0::CredentialType,
        k0::ErrorReason,
        k0::BatchErrorContinuationOption,
        k0::ResultStatusEnumeration,
        k0::KeyWrapType,
        k0::FIPS186Variation,
        k0::DRBGAlgorithm,
        k0::RNGAlgorithm,
        k0::ValidationAuthorityType,
        k0::ValidationType,
        k0::UnwrapMode,
        k0::DestroyAction,
        k0::ShreddingAlgorithm,
        k0::BlockCipherMode,
        k0::PaddingMethod,
        k0::KeyRoleType,
        k0::MaskGenerator,
        k0::CertificateType,
        k0::SecretDataType,
        k0::UsageLimitsUnit,
        k0::RevocationReasonCode,
        k0::AlternativeNameType,
        k0::KeyValueLocationType,
        k0::State,
        k14::KeyCompressionType,
        k14::KeyFormatType,
        k14::WrappingMethod,
        k14::SplitKeyMethod,
        k14::NameType,
        k14::ObjectType,
        k14::CryptographicAlgorithm,
        k14::LinkType,
        k14::DerivationMethod,
        k14::CertificateRequestType,
        k14::ValidityIndicator,
        k14::QueryFunction,
        k14::CancellationResult,
        k14::PutFunction,
        k14::OperationEnumeration,
        k14::ResultReason,
        k14::EncodingOption,
        k14::ObjectGroupMember,
        k14::ProfileName,
        k14::ClientRegistrationMethod,
        k14::RecommendedCurve,
        k14::DigitalSignatureAlgorithm,
        k14::OpaqueDataType,
        k14::Tag,
        k21::BatchErrorContinuationOption,
        k21::UsageLimitsUnit,
        k21::KeyCompressionType,
        k21::KeyFormatType,
        k21::WrappingMethod,
        k21::SplitKeyMethod,
        k21::NameType,
        k21::CryptographicAlgorithm,
        k21::LinkType,
        k21::DerivationMethod,
        k21::CertificateRequestType,
        k21::ValidityIndicator,
        k21::QueryFunction,
        k21::OperationEnumeration,
        k21::EncodingOption,
        k21::ObjectGroupMember,
        k21::ProfileName,
        k21::ClientRegistrationMethod,
        k21::RecommendedCurve,
        k21::DigitalSignatureAlgorithm,
        k21::OpaqueDataType,
        k21::Tag,
        k21::UniqueIdentifierEnumeration,
        k21::NistKeyType,
        k21::ProtectionLevel,
        k21::RotateNameType,
        k21::RNGMode,
        k21::ItemType,
        k21::AdjustmentType,
        k21_obj::ObjectType,
        k21_ops::PKCS11Function,
        k21_ops::PKCS11ReturnCode,
    );
    let golden: Vec<&str> = GOLDEN.lines().collect();
    let changed: Vec<&String> = actual
        .iter()
        .filter(|line| !golden.contains(&line.as_str()))
        .collect();
    if !changed.is_empty() {
        let path = std::env::temp_dir().join("enum_names.golden.actual");
        drop(std::fs::write(&path, actual.join("\n") + "\n"));
        panic!(
            "persisted enumeration names changed or are missing from enum_names.golden (actual \
             list written to {}):\n{}",
            path.display(),
            changed
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}
