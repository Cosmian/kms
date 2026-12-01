//! Version-generic KMIP trait system.
//!
//! This module defines the trait hierarchy that allows KMS operation handlers
//! to be generic over KMIP protocol versions (1.0–3.0).
//!
//! # Architecture
//!
//! ```text
//! KmipVersion (minimal: protocol_version, Operation enum, serde)
//!     │
//!     └── KmipOps (fat supertrait: per-operation associated types)
//!             │
//!             ├── CreateRequest / CreateResponse
//!             ├── GetRequest / GetResponse
//!             ├── EncryptRequest / EncryptResponse
//!             └── ... (30+ operation pairs)
//! ```
//!
//! Each major version (`Kmip1`, `Kmip2`, `Kmip3`) implements these traits.
//! The minor version is carried as a field and used for boundary validation
//! via `#[kmip(since = ..., removed_in = ...)]` annotations.

mod attributes;
mod objects;
mod operation_meta;
mod operations;
mod version;
pub mod version_support;

// Trait implementations for existing types
mod conversions;
mod impl_attributes_v1;
mod impl_attributes_v2;
mod impl_object;
mod impl_operations_v2;

pub use attributes::KmipAttributes;
pub use objects::KmipObject;
pub use operation_meta::KmipOperationMeta;
pub use operations::*;
pub use version::{Kmip1, Kmip2, Kmip3, KmipOps, KmipVersion};
pub use version_support::{is_operation_defined_in_major, is_operation_supported};
