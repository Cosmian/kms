use proc_macro::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Lit, parse_macro_input};

/// Serialize a KMIP enum variant with both the variant name and value.
///
/// The name and the value are part of the KMIP specification. The name is used
/// when serializing to TTLV JSON, and the value is used when serializing to TTLV bytes.
///
/// # Usage
/// ```Rust
/// #[derive(Deserialize, KmipEnumSerialize, Copy, Clone, strum::IntoStaticStr)]
/// #[repr(u32)]
/// pub enum ObjectType {
///   Certificate = 0x00000001,
///   SymmetricKey = 0x00000002,
/// }
/// ```
/// Please note that:
/// - The enum must derive `Copy` and `strum::IntoStaticStr` in addition to `KmipEnumSerialize`.
/// - The enum must be `repr(u32)`.
///
/// # Explanation
///
/// When serializing enum with variant name and value, such as:
/// ```Rust
/// pub enum ObjectType {
///   Certificate = 0x00000001,
///   SymmetricKey = 0x00000002,
/// }
/// ```
/// serde will lose the variant value, and only serialize the variant name
/// with the default Serialize implementation.
///
/// `KmipEnumSerialize` will serialize the variant name and value.
///
/// It achieves this using two "tricks":
/// 1. With the help of `strum::IntoStaticStr`, it converts the variant name to a static string
///    required by `serde::Serialize::serialize_unit_variant`.
/// 2. It uses `*self as u32` to get the variant value, which requires the enum to derive
///    the `Copy` trait. The value is then inserted in lieu of the index value, which is normally
///    just a counter over the variants starting at 0.
#[proc_macro_derive(KmipEnumSerialize)]
pub fn kmip_serialize_derive(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let name = &input.ident;

    let expanded = quote! {
        impl Serialize for #name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                // Get the variant name as a static string using strum::IntoStaticStr
                let variant_name: &'static str = self.into();
                // Get the variant value as u32 using `Copy`
                let variant_value: u32 = *self as u32;
                serializer.serialize_unit_variant(stringify!(#name), variant_value, variant_name)
            }
        }
    };

    TokenStream::from(expanded)
}

/// Deserialize a KMIP enum variant from either the variant value or name.
/// The macro supports deserializing from:
/// 1. The numeric value (using `strum::FromRepr`)
/// 2. The string name (using `std::str::FromStr`)
///
/// # Usage
/// ```Rust
/// #[derive(KmipEnumSerialize, KmipEnumDeserialize, EnumString, FromRepr, Copy, Clone)]
/// #[repr(u32)]
/// pub enum ObjectType {
///   Certificate = 0x00000001,
///   SymmetricKey = 0x00000002,
/// }
/// ```
///
/// Please note that:
/// - The enum must derive `strum::FromRepr` for numeric deserialization
/// - The enum must derive `std::str::FromStr` (usually via `strum::EnumString`) for string deserialization
/// - The enum must be `repr(u32)`
#[proc_macro_derive(KmipEnumDeserialize)]
pub fn kmip_deserialize_derive(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let name = &input.ident;

    let expanded = quote! {
        impl<'de> Deserialize<'de> for #name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                // Deserialize either a number or a string
                struct EnumVisitor;

                impl serde::de::Visitor<'_> for EnumVisitor {
                    type Value = #name;

                    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                        formatter.write_str(concat!("a ", stringify!(#name), " variant as a u32 or string"))
                    }

                    // Handle u32 deserialization using strum::FromRepr.
                    // The "Unknown enumeration value" text is
                    // `cosmian_kmip::ttlv::UNKNOWN_ENUMERATION`: servers map it to the
                    // `Unknown Enumeration` result reason.
                    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
                    where
                        E: serde::de::Error,
                    {
                        u32::try_from(value)
                            .ok()
                            .and_then(#name::from_repr)
                            .ok_or_else(|| {
                                E::custom(format!(
                                    concat!("Unknown enumeration value: {:#010x} for ", stringify!(#name)),
                                    value
                                ))
                            })
                    }
                    // Handle string deserialization using std::str::FromStr
                    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
                    where
                        E: serde::de::Error,
                    {
                        use std::str::FromStr;
                        #name::from_str(value).map_err(|_| {
                            E::custom(format!(
                                concat!("Unknown enumeration value: {:?} for ", stringify!(#name)),
                                value
                            ))
                        })
                    }
                    // Handle string deserialization using std::str::FromStr
                    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
                    where
                        E: serde::de::Error,
                    {
                        self.visit_str(&value)
                    }
                }
                deserializer.deserialize_any(EnumVisitor)
            }
        }
    };
    TokenStream::from(expanded)
}

/// A convenience macro attribute that automatically adds all necessary derives and representations
/// for KMIP enum types.
///
/// # Usage
/// ```rust-ignore
/// use kmip_derive::kmip_enum;
/// use kmip_derive::KmipEnumSerialize;
/// use kmip_derive::KmipEnumDeserialize;
///
/// #[kmip_enum]
/// pub enum ObjectType {
///     Certificate = 0x00000001,
///     SymmetricKey = 0x00000002,
/// }
/// ```
///
/// # Features
/// This attribute does the following:
/// 1. Adds `#[repr(u32)]` to the enum automatically
/// 2. Adds the following derive macros:
///    - `KmipEnumSerialize` and `KmipEnumDeserialize` for KMIP-specific serialization
///    - Common traits: `Copy`, `Clone`, `Debug`, `Eq`, `PartialEq`
///    - String conversion: `Display`
///    - Strum traits: `EnumString`, `IntoStaticStr`, and `FromRepr` for name/value conversions
/// 3. Implements `From<Enum> for u32`, mapping each variant to its explicit discriminant
///    (every variant must declare one).
///
/// This simplifies the definition of KMIP enums by combining all necessary derives into a single attribute.
#[proc_macro_attribute]
pub fn kmip_enum(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let input = parse_macro_input!(item as DeriveInput);
    let name = &input.ident;

    let Data::Enum(data) = &input.data else {
        return syn::Error::new_spanned(name, "#[kmip_enum] only applies to enums")
            .to_compile_error()
            .into();
    };
    let mut arms = Vec::with_capacity(data.variants.len());
    for variant in &data.variants {
        let ident = &variant.ident;
        let Some((_, discriminant)) = &variant.discriminant else {
            return syn::Error::new_spanned(
                ident,
                format!("#[kmip_enum] variant `{name}::{ident}` needs an explicit discriminant"),
            )
            .to_compile_error()
            .into();
        };
        let cfgs = variant.attrs.iter().filter(|a| a.path().is_ident("cfg"));
        arms.push(quote! { #(#cfgs)* #name::#ident => #discriminant, });
    }

    // Create the derives
    let expanded = quote! {
        #[derive(
            KmipEnumSerialize,
            KmipEnumDeserialize,
            Copy,
            Clone,
            Debug,
            Eq,
            PartialEq,
            Display,
            Hash,
            strum::EnumString,
            strum::EnumIter,
            strum::IntoStaticStr,
            strum::FromRepr
        )]
        #[repr(u32)]
        #[allow(non_camel_case_types, reason = "KMIP enum variant names mirror the spec")]
        #input

        impl ::core::convert::From<#name> for u32 {
            fn from(value: #name) -> Self {
                match value {
                    #(#arms)*
                }
            }
        }
    };

    TokenStream::from(expanded)
}

// ═══════════════════════════════════════════════════════════════════════════════
// KmipOperation — version lifecycle metadata for KMIP operation types
// ═══════════════════════════════════════════════════════════════════════════════

/// Parse a version string like "1.0" or "3.1" into `(major, minor)`.
///
/// Returns `Err` with a message on invalid format.
fn parse_version_str(s: &str) -> Result<(u32, u32), String> {
    let mut parts = s.splitn(2, '.');
    let major_str = parts.next().unwrap_or_default();
    let minor_str = parts
        .next()
        .ok_or_else(|| format!("expected 'major.minor' (e.g. \"1.0\"), got \"{s}\""))?;
    let major: u32 = major_str
        .parse()
        .map_err(|e| format!("invalid major version in \"{s}\": {e}"))?;
    let minor: u32 = minor_str
        .parse()
        .map_err(|e| format!("invalid minor version in \"{s}\": {e}"))?;
    Ok((major, minor))
}

/// Derive macro implementing `KmipOperationMeta` for KMIP operation request types.
///
/// # Attributes
///
/// - `#[kmip(name = "OperationName")]` — **required**: the KMIP operation tag name.
/// - `#[kmip(since = "X.Y")]` — **required**: the version that introduced this operation.
/// - `#[kmip(removed_in = "X.Y")]` — *optional*: the version that removed this operation.
///
/// # Example
///
/// ```ignore
/// #[derive(KmipOperation)]
/// #[kmip(name = "Create", since = "1.0")]
/// pub struct Create { ... }
///
/// #[derive(KmipOperation)]
/// #[kmip(name = "Hash", since = "1.1")]
/// pub struct Hash { ... }
///
/// #[derive(KmipOperation)]
/// #[kmip(name = "Check", since = "1.4", removed_in = "3.1")]
/// pub struct Check { ... }
/// ```
#[proc_macro_derive(KmipOperation, attributes(kmip))]
pub fn kmip_operation_derive(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match kmip_operation_derive_inner(&input) {
        Ok(tokens) => tokens,
        Err(e) => e.to_compile_error().into(),
    }
}

fn kmip_operation_derive_inner(input: &DeriveInput) -> syn::Result<TokenStream> {
    let name = &input.ident;

    let mut op_name: Option<String> = None;
    let mut since: Option<String> = None;
    let mut removed_in: Option<String> = None;

    // Parse #[kmip(...)] attributes
    for attr in &input.attrs {
        if !attr.path().is_ident("kmip") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("name") {
                let value = meta.value()?;
                let lit: Lit = value.parse()?;
                if let Lit::Str(s) = lit {
                    op_name = Some(s.value());
                }
            } else if meta.path.is_ident("since") {
                let value = meta.value()?;
                let lit: Lit = value.parse()?;
                if let Lit::Str(s) = lit {
                    since = Some(s.value());
                }
            } else if meta.path.is_ident("removed_in") {
                let value = meta.value()?;
                let lit: Lit = value.parse()?;
                if let Lit::Str(s) = lit {
                    removed_in = Some(s.value());
                }
            }
            Ok(())
        })?;
    }

    let op_name =
        op_name.ok_or_else(|| syn::Error::new_spanned(name, "missing #[kmip(name = \"...\")]"))?;
    let since_str =
        since.ok_or_else(|| syn::Error::new_spanned(name, "missing #[kmip(since = \"X.Y\")]"))?;

    let (since_major, since_minor) =
        parse_version_str(&since_str).map_err(|msg| syn::Error::new_spanned(name, msg))?;

    let removed_in_expr = if let Some(ref v) = removed_in {
        let (rm_major, rm_minor) =
            parse_version_str(v).map_err(|msg| syn::Error::new_spanned(name, msg))?;
        quote! { Some((#rm_major, #rm_minor)) }
    } else {
        quote! { None }
    };

    let expanded = quote! {
        impl crate::kmip_traits::KmipOperationMeta for #name {
            fn operation_name() -> &'static str {
                #op_name
            }

            fn since() -> (u32, u32) {
                (#since_major, #since_minor)
            }

            fn removed_in() -> Option<(u32, u32)> {
                #removed_in_expr
            }
        }
    };

    Ok(TokenStream::from(expanded))
}
