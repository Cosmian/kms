use std::collections::HashSet;

use cosmian_kmip::{
    kmip_0::kmip_types::State,
    kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN,
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_types::{
            CryptographicAlgorithm, Link, LinkType, LinkedObjectIdentifier, Name, NameType,
            RotateName, RotateNameType,
        },
        requests::create_symmetric_key_kmip_object,
    },
};
use cosmian_kms_crypto::{
    crypto::KmsRng, reexport::cosmian_crypto_core::reexport::rand_core::RngCore,
};
use cosmian_kms_interfaces::{ObjectsStore, UserId};
use uuid::Uuid;

use crate::{db_error, error::DbResult};

pub(super) async fn find_attributes<DB: ObjectsStore>(db: &DB) -> DbResult<()> {
    cosmian_logger::log_init(None);

    let mut rng = KmsRng::new().seeded_csrng()?;
    let owner = UserId::from("eyJhbGciOiJSUzI1Ni");

    let mut symmetric_key_bytes = vec![0; 32];
    rng.fill_bytes(&mut symmetric_key_bytes);

    let link = Link {
        link_type: LinkType::ParentLink,
        linked_object_identifier: LinkedObjectIdentifier::TextString("foo".to_owned()),
    };

    let name = Name {
        name_type: NameType::UninterpretedTextString,
        name_value: "bar".to_owned(),
    };

    // Unique per run: the SQL and Redis backends are shared between tests.
    let rotate_name = format!("keyset-{}", Uuid::new_v4());

    let symmetric_key = create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        &symmetric_key_bytes,
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            object_type: Some(ObjectType::SymmetricKey),
            name: Some(vec![name.clone()]),
            link: Some(vec![link.clone()]),
            rotate_name: Some(RotateName::text(rotate_name.as_str())),
            ..Attributes::default()
        },
    )?;

    let uid = Uuid::new_v4().to_string();

    let uid_ = db
        .create(
            Some(uid.clone()),
            &owner,
            &symmetric_key,
            symmetric_key.attributes()?,
            &HashSet::new(),
            "",
        )
        .await?;
    assert_eq!(&uid, &uid_);

    let obj = db
        .retrieve(&uid)
        .await?
        .ok_or_else(|| db_error!("Object not found"))?;
    assert_eq!(State::PreActive, obj.state());
    assert_eq!(&symmetric_key, obj.object());
    assert_eq!(
        obj.object().attributes()?.link.as_ref().unwrap()[0].linked_object_identifier,
        LinkedObjectIdentifier::TextString("foo".to_owned())
    );
    assert_eq!(
        obj.object().attributes()?.name.as_ref().unwrap()[0].name_value,
        "bar".to_owned()
    );

    // Search for the object using its links
    let researched_attributes = Some(Attributes {
        object_type: Some(ObjectType::SymmetricKey),
        link: Some(vec![link.clone()]),
        ..Attributes::default()
    });
    let found = db
        .find(
            researched_attributes.as_ref(),
            Some(State::PreActive),
            &owner,
            true,
            VENDOR_ID_COSMIAN,
        )
        .await?;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, uid);

    // Search for the object using its name
    let researched_attributes = Some(Attributes {
        object_type: Some(ObjectType::SymmetricKey),
        name: Some(vec![name.clone()]),
        ..Attributes::default()
    });
    let found = db
        .find(
            researched_attributes.as_ref(),
            Some(State::PreActive),
            &owner,
            true,
            VENDOR_ID_COSMIAN,
        )
        .await?;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, uid);

    // Search for the object using its name and link
    let researched_attributes = Some(Attributes {
        object_type: Some(ObjectType::SymmetricKey),
        name: Some(vec![name.clone()]),
        link: Some(vec![link.clone()]),
        ..Attributes::default()
    });
    let found = db
        .find(
            researched_attributes.as_ref(),
            Some(State::PreActive),
            &owner,
            true,
            VENDOR_ID_COSMIAN,
        )
        .await?;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, uid);

    // Search for the object using its rotate name; another name must not match
    for (searched, expected) in [(rotate_name.as_str(), 1), ("keyset-not-stored", 0)] {
        let researched_attributes = Some(Attributes {
            object_type: Some(ObjectType::SymmetricKey),
            rotate_name: Some(RotateName::text(searched)),
            ..Attributes::default()
        });
        let found = db
            .find(
                researched_attributes.as_ref(),
                Some(State::PreActive),
                &owner,
                true,
                VENDOR_ID_COSMIAN,
            )
            .await?;
        assert_eq!(found.len(), expected, "rotate name {searched}");
        if expected == 1 {
            assert_eq!(found[0].0, uid);
        }

        // `find_all` (administrator Locate) has its own filter in the Redis store. It ignores the
        // owner and the shared databases keep other tests' rows, so check membership and that
        // every returned row carries the searched rotate name.
        let all = db
            .find_all(
                researched_attributes.as_ref(),
                Some(State::PreActive),
                VENDOR_ID_COSMIAN,
            )
            .await?;
        assert_eq!(
            all.iter().any(|(found_uid, ..)| found_uid == &uid),
            expected == 1,
            "find_all rotate name {searched}"
        );
        assert!(
            all.iter().all(|(_, _, attrs)| {
                attrs.rotate_name.as_ref().and_then(RotateName::value) == Some(searched)
            }),
            "find_all returned a row without rotate name {searched}"
        );
    }

    // KMIP 2.1 §6.1.28: a type-only filter matches every object that has a rotate name. Redis
    // `find` has no index keyword for it and needs another attribute (here the object type).
    // Same owner, no rotate name: must never be returned. The databases are shared, so check
    // membership rather than counts.
    let unnamed = create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        &symmetric_key_bytes,
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
    )?;
    let unnamed_uid = Uuid::new_v4().to_string();
    db.create(
        Some(unnamed_uid.clone()),
        &owner,
        &unnamed,
        unnamed.attributes()?,
        &HashSet::new(),
        "",
    )
    .await?;
    for (rotate_name_type, named_expected) in [
        (RotateNameType::UninterpretedTextString, true),
        // Only text names are stored: a URI type-only filter matches nothing.
        (RotateNameType::URI, false),
    ] {
        let type_only = Some(Attributes {
            object_type: Some(ObjectType::SymmetricKey),
            rotate_name: Some(RotateName::type_only(rotate_name_type)),
            ..Attributes::default()
        });
        let found = db
            .find(
                type_only.as_ref(),
                Some(State::PreActive),
                &owner,
                true,
                VENDOR_ID_COSMIAN,
            )
            .await?;
        let all = db
            .find_all(
                type_only.as_ref(),
                Some(State::PreActive),
                VENDOR_ID_COSMIAN,
            )
            .await?;
        for (name, rows) in [("find", &found), ("find_all", &all)] {
            assert_eq!(
                rows.iter().any(|(found_uid, ..)| found_uid == &uid),
                named_expected,
                "{name} type-only {rotate_name_type:?}: named object"
            );
            assert!(
                rows.iter().all(|(found_uid, ..)| found_uid != &unnamed_uid),
                "{name} type-only {rotate_name_type:?} returned an object without rotate name"
            );
            assert!(
                rows.iter().all(|(_, _, attrs)| attrs.rotate_name.is_some()),
                "{name} type-only {rotate_name_type:?} returned a row without rotate name"
            );
        }
    }

    // A valued URI filter must not match the stored text name either (all stores agree).
    let uri_named = Some(Attributes {
        object_type: Some(ObjectType::SymmetricKey),
        rotate_name: Some(RotateName::new(rotate_name.as_str(), RotateNameType::URI)),
        ..Attributes::default()
    });
    assert!(
        db.find(
            uri_named.as_ref(),
            Some(State::PreActive),
            &owner,
            true,
            VENDOR_ID_COSMIAN,
        )
        .await?
        .iter()
        .all(|(found_uid, ..)| found_uid != &uid),
        "find with a valued URI rotate name matched a text name"
    );
    assert!(
        db.find_all(
            uri_named.as_ref(),
            Some(State::PreActive),
            VENDOR_ID_COSMIAN
        )
        .await?
        .iter()
        .all(|(found_uid, ..)| found_uid != &uid),
        "find_all with a valued URI rotate name matched a text name"
    );

    // Define a link vector not present in any database objects
    let link = vec![Link {
        link_type: LinkType::ParentLink,
        linked_object_identifier: LinkedObjectIdentifier::TextString("bar".to_owned()),
    }];

    let researched_attributes = Some(Attributes {
        object_type: Some(ObjectType::SymmetricKey),
        link: Some(link.clone()),
        ..Attributes::default()
    });
    let found = db
        .find(
            researched_attributes.as_ref(),
            Some(State::PreActive),
            &owner,
            true,
            VENDOR_ID_COSMIAN,
        )
        .await?;
    assert_eq!(found.len(), 0);

    // Find returns the stored metadata attributes, not the key block ones, which can differ.
    let key = create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        &symmetric_key_bytes,
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Attributes::default()
        },
    )?;
    let mut metadata = key.attributes()?.clone();
    metadata.name = Some(vec![Name {
        name_type: NameType::UninterpretedTextString,
        name_value: "metadata-only".to_owned(),
    }]);
    let key_uid = db
        .create(None, &owner, &key, &metadata, &HashSet::new(), "")
        .await?;
    let found = db.find(None, None, &owner, true, VENDOR_ID_COSMIAN).await?;
    let found_all = db.find_all(None, None, VENDOR_ID_COSMIAN).await?;
    for rows in [found, found_all] {
        let (_, _, attributes) = rows
            .iter()
            .find(|(found_uid, ..)| found_uid == &key_uid)
            .ok_or_else(|| db_error!("the key is not found"))?;
        assert_eq!(attributes.name, metadata.name);
    }

    Ok(())
}
