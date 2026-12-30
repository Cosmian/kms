use std::{collections::HashSet, future::Future};

use cosmian_kmip::{
    kmip_0::kmip_types::{CryptographicUsageMask, X509CertificateIdentifier},
    kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN,
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_operations::LocateDateRange,
        kmip_types::{
            CertificateAttributes, CryptographicAlgorithm, Name, NameType, UsageLimits,
            UsageLimitsUnit, VendorAttribute, VendorAttributeValue,
        },
        requests::create_symmetric_key_kmip_object,
    },
};
use cosmian_kms_interfaces::{FindOptions, ObjectsStore, UserId};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::DbResult;

fn vendor(name: &str, value: VendorAttributeValue) -> VendorAttribute {
    VendorAttribute {
        vendor_identification: "acme".to_owned(),
        attribute_name: name.to_owned(),
        attribute_value: value,
    }
}

fn text(value: &str) -> VendorAttributeValue {
    VendorAttributeValue::TextString(value.to_owned())
}

fn vendor_filter(vendor_attributes: Vec<VendorAttribute>) -> Attributes {
    Attributes {
        vendor_attributes: Some(vendor_attributes),
        ..Attributes::default()
    }
}

fn ts(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

fn range(name: &str, start: i64, end: i64) -> LocateDateRange {
    LocateDateRange {
        attribute_name: name.to_owned(),
        start: ts(start),
        end: ts(end),
    }
}

async fn create<DB: ObjectsStore>(
    db: &DB,
    owner: &UserId,
    attributes: Attributes,
) -> DbResult<String> {
    let attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        object_type: Some(ObjectType::SymmetricKey),
        ..attributes
    };
    let object = create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, &[0_u8; 32], &attributes)?;
    Ok(db
        .create(
            None,
            owner,
            &object,
            object.attributes()?,
            &HashSet::new(),
            "",
        )
        .await?)
}

async fn locate<DB: ObjectsStore>(
    db: &DB,
    owner: &UserId,
    filter: &Attributes,
    date_ranges: Vec<LocateDateRange>,
) -> DbResult<HashSet<String>> {
    Ok(db
        .find_with_options(
            Some(filter),
            None,
            owner,
            true,
            VENDOR_ID_COSMIAN,
            &FindOptions {
                date_ranges,
                ..FindOptions::default()
            },
        )
        .await?
        .into_iter()
        .map(|(uid, _, _)| uid)
        .collect())
}

/// Create an object carrying the custom attribute `acme:replicated = value` (multi-region tests).
pub(super) async fn create_with_custom_attribute<DB: ObjectsStore>(
    db: &DB,
    value: &str,
) -> DbResult<String> {
    create(
        db,
        &UserId::from("replication-owner"),
        vendor_filter(vec![vendor("replicated", text(value))]),
    )
    .await
}

/// Objects found by `acme:replicated = value` (multi-region tests).
pub(super) async fn locate_by_custom_attribute<DB: ObjectsStore>(
    db: &DB,
    value: &str,
) -> DbResult<HashSet<String>> {
    locate(
        db,
        &UserId::from("replication-owner"),
        &vendor_filter(vec![vendor("replicated", text(value))]),
        vec![],
    )
    .await
}

/// 32 concurrent creates and one concurrent duplicate: the duplicate alone fails, and Locate
/// finds exactly the 32 objects (no write or index entry lost under concurrency).
pub(super) async fn concurrent_creates_are_all_located<DB: ObjectsStore>(db: &DB) -> DbResult<()> {
    let run = Uuid::new_v4().simple().to_string();
    let owner = UserId::from(format!("concurrent-{run}"));
    let dup_uid = format!("dup-{run}");
    let filter = vendor_filter(vec![vendor("batch", text(&run))]);
    let dup_attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        object_type: Some(ObjectType::SymmetricKey),
        ..Attributes::default()
    };
    let dup_object =
        create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, &[0_u8; 32], &dup_attributes)?;
    let dup_object_attributes = dup_object.attributes()?;
    let no_tags = HashSet::new();
    let create_dup = || {
        db.create(
            Some(dup_uid.clone()),
            &owner,
            &dup_object,
            dup_object_attributes,
            &no_tags,
            "",
        )
    };
    create_dup().await?;

    let (created, duplicate) = tokio::join!(
        futures::future::join_all((0..32).map(|_| create(db, &owner, filter.clone()))),
        create_dup()
    );
    crate::db_ensure!(
        matches!(&duplicate, Err(e) if e.to_string().contains("already exist")),
        "duplicate UID '{dup_uid}' not rejected as existing: {duplicate:?}"
    );
    let created = created.into_iter().collect::<DbResult<HashSet<String>>>()?;
    crate::db_ensure!(created.len() == 32, "{} objects created", created.len());
    let found = locate(db, &owner, &filter, vec![]).await?;
    crate::db_ensure!(
        found == created,
        "Locate found {} of the 32 objects, plus {} others",
        found.intersection(&created).count(),
        found.difference(&created).count()
    );
    Ok(())
}

fn set<const N: usize>(uids: [&String; N]) -> HashSet<String> {
    uids.into_iter().cloned().collect()
}

/// Locate on Vendor Attributes, instance-correlated structures, masks, limits and date ranges:
/// the same exact answers on every backend (KMIP 2.1 §6.1.28: every requested attribute must match).
pub(super) async fn locate_index<DB: ObjectsStore>(db: &DB) -> DbResult<()> {
    // Unique per run: the SQL and Redis backends are shared between tests.
    let run = Uuid::new_v4().simple().to_string();
    let owner = UserId::from(format!("locate-index-{run}"));
    let dept = format!("dept-{run}");
    let long_prefix = "x".repeat(191);

    let finance = create(
        db,
        &owner,
        Attributes {
            vendor_attributes: Some(vec![
                vendor("department", text(&format!("finance-{dept}"))),
                vendor("env", text("prod")),
                vendor("cost", VendorAttributeValue::Integer(5)),
                vendor("long", text(&format!("{long_prefix}-a"))),
            ]),
            contact_information: Some("ops".to_owned()),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            usage_limits: Some(UsageLimits {
                usage_limits_unit: UsageLimitsUnit::Byte,
                usage_limits_count: Some(100),
                usage_limits_total: 1000,
            }),
            name: Some(vec![
                Name {
                    name_type: NameType::URI,
                    name_value: format!("n1-{run}"),
                },
                Name {
                    name_type: NameType::UninterpretedTextString,
                    name_value: format!("n2-{run}"),
                },
            ]),
            activation_date: Some(ts(1_000)),
            ..Attributes::default()
        },
    )
    .await?;
    let hr = create(
        db,
        &owner,
        Attributes {
            vendor_attributes: Some(vec![
                vendor("department", text(&format!("hr-{dept}"))),
                vendor("env", text("prod")),
                vendor("cost", VendorAttributeValue::LongInteger(5)),
                vendor("long", text(&format!("{long_prefix}-b"))),
            ]),
            cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
            activation_date: Some(ts(2_000)),
            ..Attributes::default()
        },
    )
    .await?;
    // Many Vendor Attributes: the last one is as findable as the first.
    let many = create(
        db,
        &owner,
        Attributes {
            vendor_attributes: Some(
                (0..50)
                    .map(|i| vendor(&format!("attr{i}"), text(&format!("v{i}-{run}"))))
                    .collect(),
            ),
            ..Attributes::default()
        },
    )
    .await?;

    let owner_ref = &owner;
    let find =
        |attributes: Attributes| async move { locate(db, owner_ref, &attributes, vec![]).await };

    // Vendor Attribute equality, ANDead
    assert_eq!(
        find(vendor_filter(vec![vendor(
            "department",
            text(&format!("finance-{dept}"))
        )]))
        .await?,
        set([&finance])
    );
    assert_eq!(
        find(vendor_filter(vec![vendor("env", text("prod"))])).await?,
        set([&finance, &hr])
    );
    assert_eq!(
        find(vendor_filter(vec![
            vendor("env", text("prod")),
            vendor("department", text(&format!("hr-{dept}"))),
            vendor("cost", VendorAttributeValue::LongInteger(5)),
        ]))
        .await?,
        set([&hr])
    );
    // an Integer 5 is not a LongInteger 5
    assert_eq!(
        find(vendor_filter(vec![vendor(
            "cost",
            VendorAttributeValue::Integer(5)
        )]))
        .await?,
        set([&finance])
    );
    assert!(
        find(vendor_filter(vec![
            vendor("env", text("prod")),
            vendor("department", text("nobody")),
        ]))
        .await?
        .is_empty()
    );
    // another vendor identification is another attribute
    let mut other_vendor = vendor("department", text(&format!("finance-{dept}")));
    "other".clone_into(&mut other_vendor.vendor_identification);
    assert!(find(vendor_filter(vec![other_vendor])).await?.is_empty());

    // 50 Vendor Attributes
    assert_eq!(
        find(vendor_filter(vec![vendor(
            "attr49",
            text(&format!("v49-{run}"))
        )]))
        .await?,
        set([&many])
    );

    // values longer than the index key stay distinguishable
    assert_eq!(
        find(vendor_filter(vec![vendor(
            "long",
            text(&format!("{long_prefix}-a"))
        )]))
        .await?,
        set([&finance])
    );
    assert_eq!(
        find(vendor_filter(vec![vendor(
            "long",
            text(&format!("{long_prefix}-c"))
        )]))
        .await?,
        HashSet::new()
    );

    // the leaves of a requested Name must match one stored Name
    let name = |name_type, value: &str| Attributes {
        name: Some(vec![Name {
            name_type,
            name_value: format!("{value}-{run}"),
        }]),
        ..Attributes::default()
    };
    assert_eq!(find(name(NameType::URI, "n1")).await?, set([&finance]));
    assert_eq!(
        find(name(NameType::UninterpretedTextString, "n2")).await?,
        set([&finance])
    );
    assert!(
        find(name(NameType::UninterpretedTextString, "n1"))
            .await?
            .is_empty()
    );
    assert!(find(name(NameType::URI, "n2")).await?.is_empty());

    // usage mask: the requested bits must all be set
    let mask = |mask| Attributes {
        cryptographic_usage_mask: Some(mask),
        vendor_attributes: Some(vec![vendor("env", text("prod"))]),
        ..Attributes::default()
    };
    assert_eq!(
        find(mask(CryptographicUsageMask::Encrypt)).await?,
        set([&finance])
    );
    assert_eq!(
        find(mask(
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt
        ))
        .await?,
        set([&finance])
    );
    assert!(
        find(mask(
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Sign
        ))
        .await?
        .is_empty()
    );

    // contact information
    let contact = |c: &str| Attributes {
        contact_information: Some(c.to_owned()),
        vendor_attributes: Some(vec![vendor("env", text("prod"))]),
        ..Attributes::default()
    };
    assert_eq!(find(contact("ops")).await?, set([&finance]));
    assert!(find(contact("dev")).await?.is_empty());

    // usage limits: at least the requested units
    let limits = |count, total| Attributes {
        usage_limits: Some(UsageLimits {
            usage_limits_unit: UsageLimitsUnit::Byte,
            usage_limits_count: Some(count),
            usage_limits_total: total,
        }),
        vendor_attributes: Some(vec![vendor("env", text("prod"))]),
        ..Attributes::default()
    };
    assert_eq!(find(limits(50, 500)).await?, set([&finance]));
    assert_eq!(find(limits(100, 1000)).await?, set([&finance]));
    assert!(find(limits(101, 1000)).await?.is_empty());

    // date ranges are inclusive; a bare date is an equality
    let env_prod = vendor_filter(vec![vendor("env", text("prod"))]);
    let ranged = |start, end| {
        locate(
            db,
            &owner,
            &env_prod,
            vec![range("ActivationDate", start, end)],
        )
    };
    assert_eq!(ranged(500, 1_500).await?, set([&finance]));
    assert_eq!(ranged(1_000, 2_000).await?, set([&finance, &hr]));
    assert_eq!(ranged(2_000, 2_000).await?, set([&hr]));
    assert!(ranged(3_000, 4_000).await?.is_empty());
    assert_eq!(
        find(Attributes {
            activation_date: Some(ts(2_000)),
            ..env_prod.clone()
        })
        .await?,
        set([&hr])
    );
    // a range alone, without attribute filter
    assert_eq!(
        locate(
            db,
            &owner,
            &Attributes::default(),
            vec![range("ActivationDate", 0, 1_500)]
        )
        .await?,
        set([&finance])
    );

    // an update replaces the indexed values
    let mut updated = db
        .retrieve(&finance)
        .await?
        .map(|owm| owm.attributes().clone())
        .unwrap_or_default();
    updated.vendor_attributes = Some(vec![vendor("department", text(&format!("legal-{dept}")))]);
    let object = create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, &[0_u8; 32], &updated)?;
    db.update_object(&finance, &object, &updated, None).await?;
    assert!(
        find(vendor_filter(vec![vendor(
            "department",
            text(&format!("finance-{dept}"))
        )]))
        .await?
        .is_empty()
    );
    assert_eq!(
        find(vendor_filter(vec![vendor(
            "department",
            text(&format!("legal-{dept}"))
        )]))
        .await?,
        set([&finance])
    );

    // a deleted object is not found any more
    db.delete(&hr).await?;
    assert!(
        find(vendor_filter(vec![vendor(
            "department",
            text(&format!("hr-{dept}"))
        )]))
        .await?
        .is_empty()
    );

    // an empty filter returns everything the user owns
    let all = find(Attributes::default()).await?;
    assert_eq!(all, set([&finance, &many]));

    // a certificate filter names the fields it sets: the other 23 do not have to be empty
    let subject = |line: &str| {
        CertificateAttributes::parse_subject_line(line)
            .map_err(|e| crate::error::DbError::InvalidRequest(e.to_string()))
    };
    let cert = create(
        db,
        &owner,
        Attributes {
            certificate_attributes: Some(Box::new(subject(&format!("CN=cn-{run},O=acme,C=FR"))?)),
            ..Attributes::default()
        },
    )
    .await?;
    let by_cn = |cn: &str| -> DbResult<Attributes> {
        Ok(Attributes {
            certificate_attributes: Some(Box::new(subject(&format!("CN={cn}"))?)),
            ..Attributes::default()
        })
    };
    assert_eq!(find(by_cn(&format!("cn-{run}"))?).await?, set([&cert]));
    assert!(find(by_cn("nobody")?).await?.is_empty());
    db.delete(&cert).await?;

    // the server-set certificate metadata (KMIP 2.1 §4.6 items, §4.61 structure) is matched
    let identifier = |serial: u8| X509CertificateIdentifier {
        issuer_distinguished_name: format!("issuer-{run}").into_bytes(),
        certificate_serial_number: vec![serial],
    };
    let metadata = |cn: &str, serial: u8| Attributes {
        certificate_subject_cn: Some(cn.to_owned()),
        certificate_issuer_cn: Some(format!("issuer-{run}")),
        x_509_certificate_identifier: Some(identifier(serial)),
        ..Attributes::default()
    };
    let leaf = create(db, &owner, metadata(&format!("leaf-{run}"), 1)).await?;
    let other = create(db, &owner, metadata(&format!("other-{run}"), 2)).await?;
    assert_eq!(
        find(Attributes {
            certificate_subject_cn: Some(format!("leaf-{run}")),
            ..Attributes::default()
        })
        .await?,
        set([&leaf])
    );
    assert_eq!(
        find(Attributes {
            x_509_certificate_identifier: Some(identifier(2)),
            ..Attributes::default()
        })
        .await?,
        set([&other])
    );
    assert_eq!(
        find(Attributes {
            certificate_issuer_cn: Some(format!("issuer-{run}")),
            ..Attributes::default()
        })
        .await?,
        set([&leaf, &other])
    );
    db.delete(&leaf).await?;
    db.delete(&other).await?;

    Ok(())
}

/// The 23 attributes #1680 found ignored by Locate on 5.30.0: one object holds each, and a
/// filter on that attribute alone returns exactly its holder, never the others (KMIP 2.1
/// §6.1.28). A `DeactivationDate` range returns only the object inside it.
pub(super) async fn locate_each_attribute<DB: ObjectsStore>(db: &DB) -> DbResult<()> {
    use cosmian_kmip::{
        kmip_0::kmip_types::{AlternativeName, AlternativeNameType, HashingAlgorithm},
        kmip_2_1::kmip_types::{
            CryptographicParameters, NistKeyType, ProtectionLevel, ProtectionStorageMasks,
        },
    };

    let run = Uuid::new_v4().simple().to_string();
    let owner = UserId::from(format!("locate-each-{run}"));
    let none = Attributes::default;
    let filters: Vec<(&str, Attributes)> = vec![
        (
            "ActivationDate",
            Attributes {
                activation_date: Some(ts(1_001)),
                ..none()
            },
        ),
        (
            "AlternativeName",
            Attributes {
                alternative_name: Some(AlternativeName {
                    alternative_name_type: AlternativeNameType::URI,
                    alternative_name_value: format!("urn:{run}"),
                }),
                ..none()
            },
        ),
        (
            "Comment",
            Attributes {
                comment: Some(run.clone()),
                ..none()
            },
        ),
        (
            "ContactInformation",
            Attributes {
                contact_information: Some(run.clone()),
                ..none()
            },
        ),
        (
            "CryptographicParameters",
            Attributes {
                cryptographic_parameters: Some(CryptographicParameters {
                    hashing_algorithm: Some(HashingAlgorithm::SHA384),
                    ..CryptographicParameters::default()
                }),
                ..none()
            },
        ),
        (
            "CryptographicUsageMask",
            Attributes {
                cryptographic_usage_mask: Some(CryptographicUsageMask::MACGenerate),
                ..none()
            },
        ),
        (
            "DeactivationDate",
            Attributes {
                deactivation_date: Some(ts(4_102_444_800)),
                ..none()
            },
        ),
        (
            "Description",
            Attributes {
                description: Some(run.clone()),
                ..none()
            },
        ),
        (
            "Extractable",
            Attributes {
                extractable: Some(false),
                ..none()
            },
        ),
        (
            "NISTKeyType",
            Attributes {
                nist_key_type: Some(NistKeyType::PrivateKeyTransportKey),
                ..none()
            },
        ),
        (
            "PKCS12FriendlyName",
            Attributes {
                pkcs_12_friendly_name: Some(run.clone()),
                ..none()
            },
        ),
        (
            "ProcessStartDate",
            Attributes {
                process_start_date: Some(ts(1_003)),
                ..none()
            },
        ),
        (
            "ProtectStopDate",
            Attributes {
                protect_stop_date: Some(ts(1_004)),
                ..none()
            },
        ),
        (
            "ProtectionLevel",
            Attributes {
                protection_level: Some(ProtectionLevel::Low),
                ..none()
            },
        ),
        (
            "ProtectionPeriod",
            Attributes {
                protection_period: Some(1_005),
                ..none()
            },
        ),
        (
            "ProtectionStorageMask",
            Attributes {
                protection_storage_masks: Some(ProtectionStorageMasks::OffSystem),
                ..none()
            },
        ),
        (
            "QuantumSafe",
            Attributes {
                quantum_safe: Some(true),
                ..none()
            },
        ),
        (
            "RotateAutomatic",
            Attributes {
                rotate_automatic: Some(true),
                ..none()
            },
        ),
        (
            "RotateInterval",
            Attributes {
                rotate_interval: Some(1_006),
                ..none()
            },
        ),
        (
            "RotateOffset",
            Attributes {
                rotate_offset: Some(1_007),
                ..none()
            },
        ),
        (
            "Sensitive",
            Attributes {
                sensitive: Some(true),
                ..none()
            },
        ),
        (
            "UsageLimits",
            Attributes {
                usage_limits: Some(UsageLimits {
                    usage_limits_unit: UsageLimitsUnit::Object,
                    usage_limits_count: Some(7),
                    usage_limits_total: 7,
                }),
                ..none()
            },
        ),
        (
            "VendorAttribute",
            vendor_filter(vec![vendor("interop", text("a vendor value"))]),
        ),
    ];
    let mut holders = Vec::with_capacity(filters.len());
    for (_, filter) in &filters {
        holders.push(create(db, &owner, filter.clone()).await?);
    }
    let plain = create(db, &owner, none()).await?;
    for ((attribute, filter), holder) in filters.iter().zip(&holders) {
        assert_eq!(
            locate(db, &owner, filter, vec![]).await?,
            set([holder]),
            "Locate by {attribute}"
        );
    }
    // the deactivation date range holds the DeactivationDate holder only
    let deactivated = &holders[6];
    assert_eq!(
        locate(
            db,
            &owner,
            &none(),
            vec![range("DeactivationDate", 4_000_000_000, 4_200_000_000)]
        )
        .await?,
        set([deactivated])
    );
    for uid in holders.iter().chain([&plain]) {
        db.delete(uid).await?;
    }
    hashed_and_literal_values_stay_distinct(db, &owner, &run).await?;
    vendor_and_attribute_names_stay_distinct(db, &owner, &run).await?;
    trailing_spaces_stay_distinct(db, &owner, &run).await
}

/// MySQL `utf8mb4_bin` ignores trailing spaces in `=`: a Comment `a` and a Comment `a `, or two
/// Vendor Attribute names that only differ by a trailing space, must still not match each other
/// (KMIP 2.1 §6.1.28).
async fn trailing_spaces_stay_distinct<DB: ObjectsStore>(
    db: &DB,
    owner: &UserId,
    run: &str,
) -> DbResult<()> {
    let comment = |c: String| Attributes {
        comment: Some(c),
        ..Attributes::default()
    };
    let bare = comment(run.to_owned());
    let padded = comment(format!("{run} "));
    let a = create(db, owner, bare.clone()).await?;
    let b = create(db, owner, padded.clone()).await?;
    assert_eq!(
        locate(db, owner, &bare, vec![]).await?,
        set([&a]),
        "Locate by a Comment without a trailing space"
    );
    assert_eq!(
        locate(db, owner, &padded, vec![]).await?,
        set([&b]),
        "Locate by a Comment with a trailing space"
    );
    let attribute = |name: &str| {
        vendor_filter(vec![VendorAttribute {
            vendor_identification: "x".to_owned(),
            attribute_name: name.to_owned(),
            attribute_value: text(run),
        }])
    };
    let bare_name = attribute("z");
    let padded_name = attribute("z ");
    let c = create(db, owner, bare_name.clone()).await?;
    let d = create(db, owner, padded_name.clone()).await?;
    assert_eq!(
        locate(db, owner, &bare_name, vec![]).await?,
        set([&c]),
        "Locate by a Vendor Attribute name without a trailing space"
    );
    assert_eq!(
        locate(db, owner, &padded_name, vec![]).await?,
        set([&d]),
        "Locate by a Vendor Attribute name with a trailing space"
    );
    for uid in [&a, &b, &c, &d] {
        db.delete(uid).await?;
    }
    Ok(())
}

/// Vendor `x:y` with name `z` and vendor `x` with name `y:z` are two Vendor Attributes: a Locate
/// on one, with the same value, must not return the other (KMIP 2.1 §6.1.28).
async fn vendor_and_attribute_names_stay_distinct<DB: ObjectsStore>(
    db: &DB,
    owner: &UserId,
    run: &str,
) -> DbResult<()> {
    let attribute = |vendor: &str, name: &str| {
        vendor_filter(vec![VendorAttribute {
            vendor_identification: vendor.to_owned(),
            attribute_name: name.to_owned(),
            attribute_value: text(run),
        }])
    };
    let colon_in_vendor = attribute("x:y", "z");
    let colon_in_name = attribute("x", "y:z");
    let a = create(db, owner, colon_in_vendor.clone()).await?;
    let b = create(db, owner, colon_in_name.clone()).await?;
    assert_eq!(
        locate(db, owner, &colon_in_vendor, vec![]).await?,
        set([&a]),
        "Locate by vendor x:y, name z"
    );
    assert_eq!(
        locate(db, owner, &colon_in_name, vec![]).await?,
        set([&b]),
        "Locate by vendor x, name y:z"
    );
    db.delete(&a).await?;
    db.delete(&b).await?;
    Ok(())
}

/// A value too long for the index is stored as `#` and its SHA-256: a literal of that very form
/// must not match it, and a short literal starting with `#` is still found (KMIP 2.1 §6.1.28).
async fn hashed_and_literal_values_stay_distinct<DB: ObjectsStore>(
    db: &DB,
    owner: &UserId,
    run: &str,
) -> DbResult<()> {
    let comment = |c: String| Attributes {
        comment: Some(c),
        ..Attributes::default()
    };
    let long = run.repeat(10);
    let digest = format!("#{}", hex::encode(openssl::sha::sha256(long.as_bytes())));
    let short = format!("#{run}");
    let a = create(db, owner, comment(long.clone())).await?;
    let b = create(db, owner, comment(digest.clone())).await?;
    let c = create(db, owner, comment(short.clone())).await?;
    assert_eq!(
        locate(db, owner, &comment(long), vec![]).await?,
        set([&a]),
        "Locate by a long Comment"
    );
    assert_eq!(
        locate(db, owner, &comment(digest), vec![]).await?,
        set([&b]),
        "Locate by a Comment shaped like a hashed value"
    );
    assert_eq!(
        locate(db, owner, &comment(short), vec![]).await?,
        set([&c]),
        "Locate by a short Comment starting with #"
    );
    for uid in [&a, &b, &c] {
        db.delete(uid).await?;
    }
    Ok(())
}

/// The index is rebuilt at every start: rows lost or left over by an older KMS (which does not
/// maintain them) are repaired, so the objects it wrote are found again by their attributes.
/// `damage` removes the index entries of the given object behind the store's back (and plants
/// an orphan entry where the backend has index rows); `reopen` starts a new instance on the same
/// data without clearing it.
pub(super) async fn attribute_index_reconcile_test<DB, D, DFut, R, RFut>(
    db: &DB,
    damage: D,
    reopen: R,
) -> DbResult<()>
where
    DB: ObjectsStore,
    D: FnOnce(String) -> DFut,
    DFut: Future<Output = DbResult<()>>,
    R: FnOnce() -> RFut,
    RFut: Future<Output = DbResult<DB>>,
{
    let run = Uuid::new_v4().simple().to_string();
    let owner = UserId::from(format!("reconcile-{run}"));
    let filter = vendor_filter(vec![vendor("reconcile", text(&run))]);
    let uid = create(
        db,
        &owner,
        vendor_filter(vec![vendor("reconcile", text(&run))]),
    )
    .await?;
    assert_eq!(locate(db, &owner, &filter, vec![]).await?, set([&uid]));

    damage(uid.clone()).await?;
    // the damage reached what Locate reads
    assert_eq!(locate(db, &owner, &filter, vec![]).await?, HashSet::new());

    let reopened = reopen().await?;
    assert_eq!(
        locate(&reopened, &owner, &filter, vec![]).await?,
        set([&uid])
    );
    reopened.delete(&uid).await?;
    Ok(())
}
