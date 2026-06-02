use serial_test::serial;

use crate::tests::xml::runner::run_xml_vectors_with_v30_server;

/// One test per vector family, run on the dedicated KMIP 3.0 test server (separate sqlite
/// database); each vector has its own UID placeholders.
macro_rules! xml_test {
    ($name:ident, $($file:expr),+ $(,)?) => {
        #[tokio::test]
        #[serial]
        async fn $name() {
            run_xml_vectors_with_v30_server(None, &[$($file),+]).await;
        }
    };
}

/// Like `xml_test!` for vectors that form one scenario: a later vector uses the objects an
/// earlier one created, so they share UID placeholders.
macro_rules! xml_scenario_test {
    ($name:ident, $($file:expr),+ $(,)?) => {
        #[tokio::test]
        #[serial]
        async fn $name() {
            run_xml_vectors_with_v30_server(Some(stringify!($name)), &[$($file),+]).await;
        }
    };
}

// List derived from files in ../../../../kmip/v3.0/XML/mandatory
// Grouped by prefix — each test runs multiple XML files with the same prefix

// AKLC — Asymmetric Key Lifecycle (3 files)
xml_test!(
    kmip_3_0_xml_aklc,
    "../../../kmip/v3.0/XML/mandatory/AKLC-M-1-30.xml",
    "../../../kmip/v3.0/XML/mandatory/AKLC-M-2-30.xml",
    "../../../kmip/v3.0/XML/mandatory/AKLC-M-3-30.xml",
);

// AX — Authentication eXchange (2 files)
xml_test!(
    kmip_3_0_xml_ax,
    "../../../kmip/v3.0/XML/mandatory/AX-M-1-30.xml",
    "../../../kmip/v3.0/XML/mandatory/AX-M-2-30.xml",
);

// BL — Basic Lifecycle (14 supported files; BL-M-15 to BL-M-21 require unimplemented operations)
xml_test!(
    kmip_3_0_xml_bl,
    "../../../kmip/v3.0/XML/mandatory/BL-M-1-30.xml",
    "../../../kmip/v3.0/XML/mandatory/BL-M-2-30.xml",
    "../../../kmip/v3.0/XML/mandatory/BL-M-3-30.xml",
    "../../../kmip/v3.0/XML/mandatory/BL-M-4-30.xml",
    "../../../kmip/v3.0/XML/mandatory/BL-M-5-30.xml",
    "../../../kmip/v3.0/XML/mandatory/BL-M-6-30.xml",
    "../../../kmip/v3.0/XML/mandatory/BL-M-7-30.xml",
    "../../../kmip/v3.0/XML/mandatory/BL-M-8-30.xml",
    // Skipped: BL-M-9-30 contains an invalid RSA key (p and q are not prime)
    // "../../../kmip/v3.0/XML/mandatory/BL-M-9-30.xml",
    "../../../kmip/v3.0/XML/mandatory/BL-M-10-30.xml",
    "../../../kmip/v3.0/XML/mandatory/BL-M-11-30.xml",
    "../../../kmip/v3.0/XML/mandatory/BL-M-12-30.xml",
    "../../../kmip/v3.0/XML/mandatory/BL-M-13-30.xml",
    // Skipped: BL-M-14-30 tests Locate by VendorAttribute which is not implemented in the query builder
    // "../../../kmip/v3.0/XML/mandatory/BL-M-14-30.xml",
    // TODO: BL-M-15 to BL-M-19 require CreateCredential/CreateUser (not implemented)
    // "../../../kmip/v3.0/XML/mandatory/BL-M-15-30.xml",
    // "../../../kmip/v3.0/XML/mandatory/BL-M-16-30.xml",
    // "../../../kmip/v3.0/XML/mandatory/BL-M-17-30.xml",
    // "../../../kmip/v3.0/XML/mandatory/BL-M-18-30.xml",
    // "../../../kmip/v3.0/XML/mandatory/BL-M-19-30.xml",
    // TODO: BL-M-20 requires Obliterate (not implemented)
    // "../../../kmip/v3.0/XML/mandatory/BL-M-20-30.xml",
    // TODO: BL-M-21 requires CreateGroup (not implemented)
    // "../../../kmip/v3.0/XML/mandatory/BL-M-21-30.xml",
);

// CS-AC — Crypto Services Asymmetric Cipher (8 files)
xml_test!(
    kmip_3_0_xml_cs_ac,
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-1-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-2-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-3-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-4-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-5-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-6-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-7-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-8-30.xml",
);

// CS-AC-OAEP — Crypto Services Asymmetric OAEP (10 files)
xml_test!(
    kmip_3_0_xml_cs_ac_oaep,
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-OAEP-1-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-OAEP-2-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-OAEP-3-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-OAEP-4-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-OAEP-5-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-OAEP-6-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-OAEP-7-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-OAEP-8-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-OAEP-9-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-AC-M-OAEP-10-30.xml",
);

// CS-BC — Crypto Services Block Cipher (14 files, AES-based)
xml_test!(
    kmip_3_0_xml_cs_bc,
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-1-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-2-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-3-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-4-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-5-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-6-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-7-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-8-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-9-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-10-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-11-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-12-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-13-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-14-30.xml",
);

// CS-BC-GCM — Crypto Services Block Cipher GCM (3 files)
xml_test!(
    kmip_3_0_xml_cs_bc_gcm,
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-GCM-1-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-GCM-2-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-GCM-3-30.xml",
);

// CS-BC-CHACHA20 — ChaCha20 (non-FIPS only, 4 files)
#[cfg(feature = "non-fips")]
xml_test!(
    kmip_3_0_xml_cs_bc_chacha20,
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-CHACHA20-1-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-CHACHA20-2-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-CHACHA20-3-30.xml",
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-CHACHA20-4-30.xml",
);

// CS-BC-CHACHA20POLY1305 — ChaCha20-Poly1305 AEAD (non-FIPS only, 1 file)
#[cfg(feature = "non-fips")]
xml_test!(
    kmip_3_0_xml_cs_bc_chacha20poly1305,
    "../../../kmip/v3.0/XML/mandatory/CS-BC-M-CHACHA20POLY1305-1-30.xml",
);

// CS-RNG — Crypto Services Random Number Generator (1 file)
xml_test!(
    kmip_3_0_xml_cs_rng,
    "../../../kmip/v3.0/XML/mandatory/CS-RNG-M-1-30.xml",
);

// MSGENC — Message Encoding (3 files)
// TODO: MSGENC vectors use Query with CreateCredential/Obliterate/CreateUser/CreateGroup in operations list
// "../../../kmip/v3.0/XML/mandatory/MSGENC-HTTPS-M-1-30.xml",
// "../../../kmip/v3.0/XML/mandatory/MSGENC-JSON-M-1-30.xml",
// "../../../kmip/v3.0/XML/mandatory/MSGENC-XML-M-1-30.xml",

// OMOS — Opaque Managed Object Store (1 file)
xml_test!(
    kmip_3_0_xml_omos,
    "../../../kmip/v3.0/XML/mandatory/OMOS-M-1-30.xml",
);

// PKCS11 — PKCS#11 operations (requires HSM configuration; skipped in standard test environment)
// xml_test!(
//     kmip_3_0_xml_pkcs11,
//     "../../../kmip/v3.0/XML/mandatory/PKCS11-M-1-30.xml",
// );

// QS — Query Server (2 files)
xml_test!(
    kmip_3_0_xml_qs,
    "../../../kmip/v3.0/XML/mandatory/QS-M-1-30.xml",
    "../../../kmip/v3.0/XML/mandatory/QS-M-2-30.xml",
);

// SASED — Storage Architecture Symmetric Encrypt/Decrypt (3 files)
xml_scenario_test!(
    kmip_3_0_xml_sased,
    "../../../kmip/v3.0/XML/mandatory/SASED-M-1-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SASED-M-2-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SASED-M-3-30.xml",
);

// SKFF — Symmetric Key Format and Features (12 files)
xml_test!(
    kmip_3_0_xml_skff,
    "../../../kmip/v3.0/XML/mandatory/SKFF-M-1-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SKFF-M-2-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SKFF-M-3-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SKFF-M-4-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SKFF-M-5-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SKFF-M-6-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SKFF-M-7-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SKFF-M-8-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SKFF-M-9-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SKFF-M-10-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SKFF-M-11-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SKFF-M-12-30.xml",
);

// SKLC — Symmetric Key Lifecycle (3 files)
xml_test!(
    kmip_3_0_xml_sklc,
    "../../../kmip/v3.0/XML/mandatory/SKLC-M-1-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SKLC-M-2-30.xml",
    "../../../kmip/v3.0/XML/mandatory/SKLC-M-3-30.xml",
);

// TL — Transport Layer (3 files, chained sequence)
xml_scenario_test!(
    kmip_3_0_xml_tl,
    "../../../kmip/v3.0/XML/mandatory/TL-M-1-30.xml",
    "../../../kmip/v3.0/XML/mandatory/TL-M-2-30.xml",
    "../../../kmip/v3.0/XML/mandatory/TL-M-3-30.xml",
);
