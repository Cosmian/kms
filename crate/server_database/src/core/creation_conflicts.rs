//! Creations of one UID that multi-region `PostgreSQL` replication discarded (#1906).
//!
//! In a split brain, two regions can create the same UID independently: automatic rotation names
//! successors deterministically (`<rotate_name>@<generation>`), so two leaders rotating one key
//! create the same successor UID with different key material. Replication keeps one row
//! everywhere, which would make the data encrypted under the other row's key undecryptable. The
//! derive trigger of the region whose row lost stages that row in `object_creation_conflicts`
//! (see `pgsql_object_state_events.sql`), and the server publishes it as a new object built by
//! [`StagedCreationConflict::copy`]. The staging table is node-local (out of the replication set)
//! and the publication deletes the staged row, so that the key material then lives in the copy
//! only.

use cosmian_kmip::{
    kmip_0::kmip_types::State,
    kmip_2_1::{kmip_attributes::Attributes, kmip_objects::Object, kmip_types::UniqueIdentifier},
    time_normalize,
};

use crate::error::{DbError, DbResult};

/// A creation of an object discarded by the same-UID convergence of multi-region replication,
/// as staged in `object_creation_conflicts`.
///
/// `Debug` is implemented by hand so that the key material is never printed.
#[derive(Clone)]
pub struct StagedCreationConflict {
    /// UID of the copy: the discarded creation identifier, so that two nodes publishing the
    /// same creation write one copy.
    pub copy_uid: String,
    /// The contested UID, whose row now holds the other creation.
    pub object_id: String,
    /// `objects.creation_id` of the discarded row; the copy is written with it, so that copies
    /// written by two regions at once are not taken for a new creation conflict.
    pub creation_id: String,
    /// The discarded object, with its key material.
    pub object: Object,
    /// The discarded row's attributes.
    pub attributes: Attributes,
    /// The discarded row's lifecycle state, when it had one.
    pub state: Option<State>,
    /// The discarded row's owner, kept by the copy.
    pub owner: String,
    /// The discarded row's authorization domain, kept by the copy.
    pub domain: String,
}

impl std::fmt::Debug for StagedCreationConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedCreationConflict")
            .field("copy_uid", &self.copy_uid)
            .field("object_id", &self.object_id)
            .field("creation_id", &self.creation_id)
            .field("state", &self.state)
            .field("owner", &self.owner)
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

impl StagedCreationConflict {
    /// The object, attributes and state of the copy to publish under [`Self::copy_uid`].
    ///
    /// The key material is unchanged, so the copy still decrypts and verifies what the discarded
    /// creation protected. The copy is retired the way a re-key retires a key
    /// ([`Attributes::retire_for_replacement`]): no Name, a Deactivation Date (now, unless the
    /// discarded row had a past one), and a `ReplacementObjectLink` to the contested UID. That
    /// link type is the closest KMIP 2.1 one (§11.28, Table 464: "the key that resulted from the
    /// re-key of the current key"): the object now living under the contested UID took the
    /// copy's place, as a re-key replacement does, and a client reading a Deactivated key with
    /// that link knows which key to use instead. The rotation attributes are removed so that
    /// neither keyset resolution (`find_by_rotate_name`) nor the rotation scheduler
    /// (`find_due_for_rotation`) ever picks it, and its tags are removed, as the `tags` index of
    /// the copy is empty: a lookup by tag finds the contested object only. The embedded key block
    /// attributes, when readable (not wrapped), get the same edits, as Revoke and Re-key do.
    ///
    /// The state is Deactivated, unless the discarded row was further in its lifecycle
    /// (Compromised or Destroyed): publication never moves a key back.
    ///
    /// # Errors
    /// Fails when the copy would be published under the contested UID itself or under an empty
    /// UID, or when the current time cannot be read.
    pub fn copy(&self, vendor_id: &str) -> DbResult<(Object, Attributes, State)> {
        if self.copy_uid.is_empty() || self.copy_uid == self.object_id {
            return Err(DbError::InvalidRequest(format!(
                "staged creation conflict of `{}`: invalid copy UID `{}`",
                self.object_id, self.copy_uid
            )));
        }
        let state = copy_state(self.state.or(self.attributes.state));
        let now = time_normalize()?;
        let retire = |attributes: &mut Attributes| -> DbResult<()> {
            let deactivate = attributes.deactivation_date.is_none_or(|date| date > now);
            attributes.retire_for_replacement(&self.object_id, deactivate)?;
            attributes.state = Some(state);
            attributes.rotate_name = None;
            attributes.rotate_interval = None;
            attributes.rotate_automatic = None;
            attributes.rotate_offset = None;
            attributes.rotate_latest = None;
            if attributes.unique_identifier.is_some() {
                attributes.unique_identifier =
                    Some(UniqueIdentifier::TextString(self.copy_uid.clone()));
            }
            drop(attributes.remove_tags(vendor_id));
            Ok(())
        };
        let mut object = self.object.clone();
        if let Ok(object_attributes) = object.attributes_mut() {
            retire(object_attributes)?;
        }
        let mut attributes = self.attributes.clone();
        retire(&mut attributes)?;
        Ok((object, attributes, state))
    }
}

/// Deactivated, or the discarded state when it is further in the lifecycle.
const fn copy_state(state: Option<State>) -> State {
    match state {
        Some(
            kept @ (State::Deactivated
            | State::Compromised
            | State::Destroyed
            | State::Destroyed_Compromised),
        ) => kept,
        Some(State::PreActive | State::Active) | None => State::Deactivated,
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use cosmian_kmip::{
        kmip_0::kmip_types::State,
        kmip_2_1::{
            extra::tagging::VENDOR_ID_COSMIAN,
            kmip_attributes::Attributes,
            kmip_objects::Object,
            kmip_types::{
                CryptographicAlgorithm, LinkType, LinkedObjectIdentifier, Name, NameType,
                RotateName, UniqueIdentifier,
            },
            requests::create_symmetric_key_kmip_object,
        },
        time_normalize,
    };
    use time::Duration;

    use super::StagedCreationConflict;
    use crate::error::{DbError, DbResult};

    const CONTESTED: &str = "keyset@2";
    const COPY: &str = "0b9a6f0e-0d43-4d4c-9a52-3b8f1f2a4c11";

    fn key(attributes: &Attributes) -> DbResult<Object> {
        let mut object = create_symmetric_key_kmip_object(
            VENDOR_ID_COSMIAN,
            &[7_u8; 32],
            &Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                ..Default::default()
            },
        )?;
        *object.attributes_mut()? = attributes.clone();
        Ok(object)
    }

    fn staged(attributes: Attributes, state: Option<State>) -> DbResult<StagedCreationConflict> {
        Ok(StagedCreationConflict {
            copy_uid: COPY.to_owned(),
            object_id: CONTESTED.to_owned(),
            creation_id: COPY.to_owned(),
            object: key(&attributes)?,
            attributes,
            state,
            owner: "owner".to_owned(),
            domain: String::new(),
        })
    }

    /// A rotation successor as auto-rotation writes it: named, in a keyset, scheduled, tagged.
    fn rotated_attributes() -> DbResult<Attributes> {
        let mut attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            name: Some(vec![Name {
                name_value: "app-key".to_owned(),
                name_type: NameType::UninterpretedTextString,
            }]),
            rotate_name: Some(RotateName::text("keyset")),
            rotate_generation: Some(2),
            rotate_interval: Some(3600),
            rotate_automatic: Some(true),
            rotate_offset: Some(60),
            rotate_latest: Some(true),
            state: Some(State::Active),
            unique_identifier: Some(UniqueIdentifier::TextString(CONTESTED.to_owned())),
            ..Default::default()
        };
        attributes.set_link(
            LinkType::ReplacedObjectLink,
            LinkedObjectIdentifier::TextString("keyset@1".to_owned()),
        );
        attributes.set_link(
            LinkType::ReplacementObjectLink,
            LinkedObjectIdentifier::TextString("keyset@3".to_owned()),
        );
        attributes.set_tags(VENDOR_ID_COSMIAN, ["app"])?;
        Ok(attributes)
    }

    fn assert_retired(attributes: &Attributes, state: State) {
        assert_eq!(attributes.state, Some(state));
        assert!(attributes.name.is_none());
        assert!(attributes.rotate_name.is_none());
        assert!(attributes.rotate_interval.is_none());
        assert!(attributes.rotate_automatic.is_none());
        assert!(attributes.rotate_offset.is_none());
        assert!(attributes.rotate_latest.is_none());
        assert!(attributes.deactivation_date.is_some());
        assert_eq!(
            attributes.get_links(LinkType::ReplacementObjectLink),
            vec![LinkedObjectIdentifier::TextString(CONTESTED.to_owned())]
        );
        assert!(attributes.get_tags(VENDOR_ID_COSMIAN).is_empty());
    }

    #[test]
    fn copy_of_rotation_successor_is_deactivated_and_out_of_lookups() -> DbResult<()> {
        let conflict = staged(rotated_attributes()?, Some(State::Active))?;
        let (object, attributes, state) = conflict.copy(VENDOR_ID_COSMIAN)?;
        assert_eq!(state, State::Deactivated);
        assert_retired(&attributes, State::Deactivated);
        assert_retired(object.attributes()?, State::Deactivated);
        // The predecessor link and the generation stay as history.
        assert_eq!(
            attributes.get_link(LinkType::ReplacedObjectLink),
            Some(LinkedObjectIdentifier::TextString("keyset@1".to_owned()))
        );
        assert_eq!(attributes.rotate_generation, Some(2));
        assert_eq!(
            attributes.unique_identifier,
            Some(UniqueIdentifier::TextString(COPY.to_owned()))
        );
        // The key material is the discarded one.
        assert_eq!(
            object.key_block()?.key_bytes()?,
            conflict.object.key_block()?.key_bytes()?
        );
        Ok(())
    }

    #[test]
    fn copy_without_name_or_rotation_attributes() -> DbResult<()> {
        let conflict = staged(Attributes::default(), None)?;
        let (object, attributes, state) = conflict.copy(VENDOR_ID_COSMIAN)?;
        assert_eq!(state, State::Deactivated);
        assert_retired(&attributes, State::Deactivated);
        assert_retired(object.attributes()?, State::Deactivated);
        // No unique identifier attribute to rewrite: none is added.
        assert!(attributes.unique_identifier.is_none());
        Ok(())
    }

    #[test]
    fn copy_keeps_a_past_deactivation_date_and_replaces_a_future_one() -> DbResult<()> {
        let now = time_normalize()?;
        let past = now - Duration::days(3);
        let conflict = staged(
            Attributes {
                state: Some(State::Deactivated),
                deactivation_date: Some(past),
                ..Default::default()
            },
            Some(State::Deactivated),
        )?;
        let (_, attributes, state) = conflict.copy(VENDOR_ID_COSMIAN)?;
        assert_eq!(state, State::Deactivated);
        assert_eq!(attributes.deactivation_date, Some(past));

        let future = now + Duration::days(3);
        let conflict = staged(
            Attributes {
                deactivation_date: Some(future),
                ..Default::default()
            },
            Some(State::Active),
        )?;
        let (_, attributes, _) = conflict.copy(VENDOR_ID_COSMIAN)?;
        assert!(
            attributes
                .deactivation_date
                .is_some_and(|date| date < future)
        );
        Ok(())
    }

    #[test]
    fn copy_never_moves_a_key_back_in_its_lifecycle() -> DbResult<()> {
        for (staged_state, attribute_state, expected) in [
            (Some(State::PreActive), None, State::Deactivated),
            (Some(State::Compromised), None, State::Compromised),
            (Some(State::Destroyed), None, State::Destroyed),
            (
                Some(State::Destroyed_Compromised),
                None,
                State::Destroyed_Compromised,
            ),
            // No state column: the attributes' state is used.
            (None, Some(State::Compromised), State::Compromised),
        ] {
            let conflict = staged(
                Attributes {
                    state: attribute_state,
                    ..Default::default()
                },
                staged_state,
            )?;
            let (_, attributes, state) = conflict.copy(VENDOR_ID_COSMIAN)?;
            assert_eq!(state, expected, "{staged_state:?}/{attribute_state:?}");
            assert_eq!(attributes.state, Some(expected));
        }
        Ok(())
    }

    #[test]
    fn copy_under_the_contested_or_an_empty_uid_is_rejected() -> DbResult<()> {
        for copy_uid in [CONTESTED, ""] {
            let mut conflict = staged(Attributes::default(), None)?;
            conflict.copy_uid = copy_uid.to_owned();
            let err = conflict
                .copy(VENDOR_ID_COSMIAN)
                .err()
                .ok_or_else(|| DbError::ServerError(format!("copy UID `{copy_uid}` accepted")))?;
            assert!(
                matches!(&err, DbError::InvalidRequest(msg) if msg.contains("invalid copy UID")),
                "{err}"
            );
        }
        Ok(())
    }
}
