//! Operation metadata trait for compile-time version annotations.
//!
//! Types implementing `KmipOperationMeta` carry their own version lifecycle
//! information (`since`/`removed_in`), enabling automatic validation without
//! manual lookup tables.
//!
//! # Usage
//!
//! Apply `#[derive(KmipOperation)]` with `#[kmip(...)]` attributes:
//!
//! ```ignore
//! #[derive(KmipOperation)]
//! #[kmip(name = "Create", since = "1.0")]
//! pub struct Create { ... }
//!
//! #[derive(KmipOperation)]
//! #[kmip(name = "Hash", since = "1.1")]
//! pub struct Hash { ... }
//!
//! #[derive(KmipOperation)]
//! #[kmip(name = "Check", since = "1.4", removed_in = "3.1")]
//! pub struct Check { ... }
//! ```

/// Version lifecycle metadata for a KMIP operation request type.
///
/// Provides the operation name and the version range during which
/// the operation is valid.
pub trait KmipOperationMeta {
    /// The KMIP operation tag name (e.g. `"Create"`, `"Hash"`).
    fn operation_name() -> &'static str;

    /// The `(major, minor)` version in which this operation was introduced.
    fn since() -> (u32, u32);

    /// The `(major, minor)` version in which this operation was removed, if any.
    ///
    /// `None` means the operation is still present in the latest spec.
    fn removed_in() -> Option<(u32, u32)>;

    /// Check whether this operation is supported in the given KMIP version.
    #[must_use]
    fn is_supported_in(major: u32, minor: u32) -> bool {
        let (since_major, since_minor) = Self::since();

        // Version must be >= since
        let after_since = major > since_major || (major == since_major && minor >= since_minor);

        // Version must be < removed_in (if set)
        let before_removed = match Self::removed_in() {
            Some((rm_major, rm_minor)) => {
                major < rm_major || (major == rm_major && minor < rm_minor)
            }
            None => true,
        };

        after_since && before_removed
    }
}
