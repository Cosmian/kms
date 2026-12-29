//! Locate benchmark on every database backend.
//!
//! Each scenario runs twice:
//! - `<id>/server`: the full filter is handed to the store;
//! - `<id>/client`: what a customer has to do when the store ignores some attributes, i.e. query
//!   with the fields the store filters, then post-filter the returned attributes in Rust.
//!
//! Environment:
//! - `KMS_BENCH_DB`: `sqlite` (default) | `postgresql` | `mysql` | `redis` (needs `non-fips`)
//! - `KMS_BENCH_OBJECTS` (default 10000), `KMS_BENCH_VENDOR_ATTRS` (default 20)
//! - `KMS_POSTGRES_URL`, `KMS_MYSQL_URL`, `KMS_REDIS_URL`

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stderr,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "benchmark harness: a failed setup must abort the run"
)]

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    num::NonZeroUsize,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use cosmian_kms_server_database::{
    CacheParams, Database, MainDbParams,
    reexport::{
        cosmian_kmip::{
            kmip_0::kmip_types::{CryptographicUsageMask, State},
            kmip_2_1::{
                extra::tagging::VENDOR_ID_COSMIAN,
                kmip_attributes::Attributes,
                kmip_objects::ObjectType,
                kmip_types::{
                    CryptographicAlgorithm, Name, NameType, VendorAttribute, VendorAttributeValue,
                },
                requests::create_symmetric_key_kmip_object,
            },
        },
        cosmian_kms_interfaces::{AtomicOperation, DestroyedFilter, FindOptions, UserId},
    },
};
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use time::OffsetDateTime;

const VENDOR: &str = "acme";
const OWNER: &str = "bench-owner";
/// Row limit of the benchmarked Locate, as the server's default `max_locate_items`.
const LOCATE_LIMIT: usize = 1000;
const BASE_ACTIVATION: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn vendor_attr(name: &str, value: VendorAttributeValue) -> VendorAttribute {
    VendorAttribute {
        vendor_identification: VENDOR.to_owned(),
        attribute_name: name.to_owned(),
        attribute_value: value,
    }
}

fn text(v: impl Into<String>) -> VendorAttributeValue {
    VendorAttributeValue::TextString(v.into())
}

fn object_attributes(i: usize, extra_attrs: usize) -> Attributes {
    let mut mask = CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt;
    if i % 2 == 1 {
        mask |= CryptographicUsageMask::WrapKey;
    }
    let mut attributes = Attributes {
        object_type: Some(ObjectType::SymmetricKey),
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(if i.is_multiple_of(2) { 256 } else { 128 }),
        name: Some(vec![Name {
            name_type: NameType::UninterpretedTextString,
            name_value: format!("key-{i}"),
        }]),
        object_group: Some(format!("group-{}", i % 100)),
        contact_information: Some(format!("owner-{}", i % 50)),
        cryptographic_usage_mask: Some(mask),
        activation_date: Some(
            OffsetDateTime::from_unix_timestamp(BASE_ACTIVATION + i64::try_from(i).unwrap())
                .unwrap(),
        ),
        ..Attributes::default()
    };
    attributes.add_vendor_attribute(vendor_attr("department", text(format!("dept-{}", i % 20))));
    attributes.add_vendor_attribute(vendor_attr("env", text(["prod", "staging", "dev"][i % 3])));
    attributes.add_vendor_attribute(vendor_attr(
        "cost_center",
        VendorAttributeValue::Integer(i32::try_from(i % 1000).unwrap()),
    ));
    attributes.add_vendor_attribute(vendor_attr("app_id", text(format!("app-{i}"))));
    for k in 0..extra_attrs {
        attributes.add_vendor_attribute(vendor_attr(
            &format!("extra_{k}"),
            text(format!("v{k}-{}", i % 10)),
        ));
    }
    attributes
        .set_tags(VENDOR_ID_COSMIAN, [format!("tag-{}", i % 10)])
        .unwrap();
    attributes
}

fn make_object(
    attributes: &Attributes,
) -> cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_objects::Object {
    create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, &[0_u8; 32], attributes).unwrap()
}

async fn instantiate(
    backend: &str,
    dir: &tempfile::TempDir,
) -> Result<Database, Box<dyn std::error::Error>> {
    let params = match backend {
        "sqlite" => MainDbParams::Sqlite(dir.path().to_path_buf(), None),
        "postgresql" => MainDbParams::Postgres(
            std::env::var("KMS_POSTGRES_URL")
                .unwrap_or_else(|_| "postgresql://kms:kms@127.0.0.1:5432/kms".to_owned()),
            None,
        ),
        "mysql" => MainDbParams::Mysql(
            std::env::var("KMS_MYSQL_URL")
                .unwrap_or_else(|_| "mysql://kms:kms@localhost:3306/kms".to_owned())
                .parse()?,
            None,
        ),
        #[cfg(feature = "non-fips")]
        "redis" => MainDbParams::RedisFindex(
            std::env::var("KMS_REDIS_URL")
                .unwrap_or_else(|_| {
                    std::env::var("REDIS_HOST").map_or_else(
                        |_| "redis://localhost:6379".to_owned(),
                        |h| format!("redis://{h}:6379"),
                    )
                })
                .parse()?,
            zeroize::Zeroizing::new("bench".to_owned()),
        ),
        other => panic!("unsupported KMS_BENCH_DB '{other}'"),
    };
    Ok(Database::instantiate(
        &params,
        true,
        HashMap::new(),
        CacheParams {
            max_age: Duration::from_secs(60),
            max_size: NonZeroUsize::new(1000).unwrap(),
            max_ttl: None,
            disabled: true,
        },
        None,
        None,
    )
    .await?)
}

async fn seed(db: &Database, n: usize, extra_attrs: usize) {
    let owner = UserId::from(OWNER);
    let mut i = 0;
    while i < n {
        let end = (i + 500).min(n);
        let ops: Vec<AtomicOperation> = (i..end)
            .map(|k| {
                let attributes = object_attributes(k, extra_attrs);
                let object = make_object(&attributes);
                let tags: HashSet<String> = attributes.get_tags(VENDOR_ID_COSMIAN);
                AtomicOperation::Create((
                    format!("uid-{k}"),
                    owner.clone(),
                    object,
                    attributes,
                    tags,
                    String::new(),
                ))
            })
            .collect();
        db.atomic(&owner, &ops).await.expect("seed");
        i = end;
    }
}

struct Scenario {
    id: &'static str,
    filter: Attributes,
}

fn tagged(mut a: Attributes, tag: &str) -> Attributes {
    a.set_tags(VENDOR_ID_COSMIAN, [tag]).unwrap();
    a
}

fn scenarios(n: usize) -> Vec<Scenario> {
    let sym = Attributes {
        object_type: Some(ObjectType::SymmetricKey),
        ..Attributes::default()
    };
    let with_vendor = |mut a: Attributes, vas: Vec<VendorAttribute>| {
        for va in vas {
            a.add_vendor_attribute(va);
        }
        a
    };
    vec![
        Scenario {
            id: "type_algo_len",
            filter: Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                ..sym.clone()
            },
        },
        Scenario {
            id: "name_exact",
            filter: Attributes {
                name: Some(vec![Name {
                    name_type: NameType::UninterpretedTextString,
                    name_value: format!("key-{}", n / 2),
                }]),
                ..Attributes::default()
            },
        },
        Scenario {
            id: "object_group",
            filter: Attributes {
                object_group: Some("group-7".to_owned()),
                ..Attributes::default()
            },
        },
        Scenario {
            id: "tag",
            filter: tagged(Attributes::default(), "tag-3"),
        },
        Scenario {
            id: "vendor_unique",
            filter: with_vendor(
                Attributes::default(),
                vec![vendor_attr("app_id", text(format!("app-{}", n / 2)))],
            ),
        },
        Scenario {
            id: "vendor_combo",
            filter: with_vendor(
                Attributes::default(),
                vec![
                    vendor_attr("department", text("dept-5")),
                    vendor_attr("env", text("prod")),
                    vendor_attr("cost_center", VendorAttributeValue::Integer(45)),
                ],
            ),
        },
        // one filter per value type the seed carries: the index matches the KMIP type and the value
        Scenario {
            id: "vendor_typed_text",
            filter: with_vendor(
                Attributes::default(),
                vec![vendor_attr("department", text("dept-5"))],
            ),
        },
        Scenario {
            id: "vendor_typed_integer",
            filter: with_vendor(
                Attributes::default(),
                vec![vendor_attr(
                    "cost_center",
                    VendorAttributeValue::Integer(45),
                )],
            ),
        },
        // same number, other KMIP type: matches nothing, the probe still has to prove it
        Scenario {
            id: "vendor_typed_miss",
            filter: with_vendor(
                Attributes::default(),
                vec![vendor_attr(
                    "cost_center",
                    VendorAttributeValue::LongInteger(45),
                )],
            ),
        },
        Scenario {
            id: "mixed",
            filter: tagged(
                with_vendor(
                    Attributes {
                        cryptographic_length: Some(128),
                        ..sym
                    },
                    vec![vendor_attr("department", text("dept-5"))],
                ),
                "tag-3",
            ),
        },
        Scenario {
            id: "contact_info",
            filter: Attributes {
                contact_information: Some("owner-7".to_owned()),
                ..Attributes::default()
            },
        },
        Scenario {
            id: "usage_mask",
            filter: Attributes {
                cryptographic_usage_mask: Some(CryptographicUsageMask::WrapKey),
                ..Attributes::default()
            },
        },
    ]
}

/// The part of `filter` the stores filtered before the generic attribute index. Always narrowed
/// to symmetric keys: a customer would do so, and Redis-findex needs one keyword to search.
fn legacy_store_filter(filter: &Attributes) -> Attributes {
    let mut a = Attributes {
        object_type: Some(ObjectType::SymmetricKey),
        cryptographic_algorithm: filter.cryptographic_algorithm,
        cryptographic_length: filter.cryptographic_length,
        name: filter.name.clone(),
        object_group: filter.object_group.clone(),
        ..Attributes::default()
    };
    let tags = filter.get_tags(VENDOR_ID_COSMIAN);
    if !tags.is_empty() {
        a.set_tags(VENDOR_ID_COSMIAN, tags).unwrap();
    }
    a
}

/// Client-side post-filter on the attributes the legacy stores do not filter.
fn post_filter(filter: &Attributes, a: &Attributes) -> bool {
    if let Some(wanted) = &filter.vendor_attributes {
        for va in wanted.iter().filter(|va| {
            !(va.vendor_identification == VENDOR_ID_COSMIAN && va.attribute_name == "tag")
        }) {
            let found = a.vendor_attributes.as_ref().is_some_and(|have| {
                have.iter().any(|h| {
                    h.vendor_identification == va.vendor_identification
                        && h.attribute_name == va.attribute_name
                        && h.attribute_value == va.attribute_value
                })
            });
            if !found {
                return false;
            }
        }
    }
    if let Some(c) = &filter.contact_information
        && a.contact_information.as_ref() != Some(c)
    {
        return false;
    }
    if let Some(m) = filter.cryptographic_usage_mask
        && !a
            .cryptographic_usage_mask
            .is_some_and(|have| have.contains(m))
    {
        return false;
    }
    true
}

type Rows = Vec<(String, State, Attributes)>;

async fn locate_server(db: &Database, filter: &Attributes) -> Rows {
    let owner = UserId::from(OWNER);
    db.find_with_options(
        Some(filter),
        None,
        &owner,
        false,
        VENDOR_ID_COSMIAN,
        &FindOptions {
            limit: Some(LOCATE_LIMIT),
            destroyed: DestroyedFilter::Exclude,
            ..FindOptions::default()
        },
    )
    .await
    .expect("find")
}

async fn locate_client(db: &Database, filter: &Attributes) -> Rows {
    let owner = UserId::from(OWNER);
    let mut rows = db
        .find_with_options(
            Some(&legacy_store_filter(filter)),
            None,
            &owner,
            false,
            VENDOR_ID_COSMIAN,
            &FindOptions {
                limit: None,
                destroyed: DestroyedFilter::Exclude,
                ..FindOptions::default()
            },
        )
        .await
        .expect("find");
    rows.retain(|(_, _, a)| post_filter(filter, a));
    rows.truncate(LOCATE_LIMIT);
    rows
}

fn uids(rows: &Rows) -> BTreeSet<String> {
    rows.iter().map(|(uid, _, _)| uid.clone()).collect()
}

fn bench_locate(c: &mut Criterion) {
    let backend = std::env::var("KMS_BENCH_DB").unwrap_or_else(|_| "sqlite".to_owned());
    let n = env_usize("KMS_BENCH_OBJECTS", 10_000);
    let extra = env_usize("KMS_BENCH_VENDOR_ATTRS", 20);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let db = rt.block_on(async {
        let db = instantiate(&backend, &dir).await.expect("instantiate");
        let start = std::time::Instant::now();
        seed(&db, n, extra).await;
        eprintln!("seeded {n} objects in {:?}", start.elapsed());
        db
    });

    let scenarios = scenarios(n);
    let consistent = std::env::var("KMS_BENCH_CHECK").is_ok_and(|v| v == "1");
    for s in &scenarios {
        let (server, client) = rt.block_on(async {
            (
                locate_server(&db, &s.filter).await,
                locate_client(&db, &s.filter).await,
            )
        });
        eprintln!(
            "{}: server {} rows, client {} rows",
            s.id,
            server.len(),
            client.len()
        );
        if consistent {
            assert_eq!(server.len(), client.len(), "{}: row count", s.id);
            // At the limit both sides return a page of a larger match set: the server page is
            // ordered (newest first), the client baseline fetches with no limit hence no ORDER BY,
            // so on PostgreSQL (heap order) the two pages hold different rows. Compare the rows
            // only when the match set fits in one page.
            if server.len() < LOCATE_LIMIT {
                assert_eq!(uids(&server), uids(&client), "{}: server != client", s.id);
            }
        }
    }

    let mut group = c.benchmark_group(format!("locate/{backend}/{n}"));
    group
        .sample_size(10)
        .warm_up_time(Duration::from_secs(2))
        .measurement_time(Duration::from_secs(10));
    for s in &scenarios {
        group.bench_function(format!("{}/server", s.id), |b| {
            b.to_async(&rt).iter(|| locate_server(&db, &s.filter));
        });
        group.bench_function(format!("{}/client", s.id), |b| {
            b.to_async(&rt).iter(|| locate_client(&db, &s.filter));
        });
    }

    let counter = AtomicU64::new(0);
    let owner = UserId::from(OWNER);
    group.bench_function("create_with_vendor_attrs", |b| {
        b.to_async(&rt).iter_batched(
            || {
                let i = n + usize::try_from(counter.fetch_add(1, Ordering::Relaxed)).unwrap();
                let attributes = object_attributes(i, extra);
                let object = make_object(&attributes);
                (format!("uid-new-{i}"), attributes, object)
            },
            |(uid, attributes, object)| {
                let owner = owner.clone();
                let db = &db;
                async move {
                    let tags = attributes.get_tags(VENDOR_ID_COSMIAN);
                    db.create(Some(uid), &owner, &object, &attributes, &tags, "")
                        .await
                        .expect("create")
                }
            },
            BatchSize::PerIteration,
        );
    });
    group.finish();
}

criterion_group!(benches, bench_locate);
criterion_main!(benches);
