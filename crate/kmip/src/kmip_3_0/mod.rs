// KMIP 3.0 type layer — fully independent from kmip_2_1.
//
// The server processes KMIP 3.0 wire requests by:
//   1. Deserializing into kmip_3_0 types (this module)
//   2. Converting to kmip_2_1 types at the dispatch boundary (see conversions.rs)
//   3. Calling the existing kmip_2_1-typed KMS core methods
//   4. Converting the response back to kmip_3_0 types for the wire response
//
// PQC algorithms (MLKEM_*, MLDSA_*, SLHDSA_*) are defined here canonically
// and also kept in kmip_2_1 for backward compatibility.
//
// KMIP 3.0 specification:
//   https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd01/kmip-spec-v3.0-csd01.html

pub mod conversions;
pub mod kmip_attributes;
pub mod kmip_data_structures;
pub mod kmip_messages;
pub mod kmip_objects;
pub mod kmip_operations;
pub mod kmip_types;
