use core::fmt::Write as _;

use cosmian_kmip::{
    kmip_0::kmip_types::State,
    kmip_2_1::{
        kmip_attributes::Attributes, kmip_operations::LocateDateRange, kmip_types::UniqueIdentifier,
    },
};
use cosmian_kms_interfaces::{DestroyedFilter, FindOptions};

use crate::{
    error::DbResult,
    stores::attribute_index::{Predicate, criteria},
};

/// Handle different placeholders naming (bind parameter or
/// function) in SQL databases.
/// This trait contains default naming overridden
/// by implementation if needed
pub(super) trait PlaceholderTrait {
    const NEEDS_INTEGER_CAST: bool = true;
    /// SQL literal that equals `true` when compared with a JSON-extracted boolean.
    ///
    /// `SQLite` `json_extract` returns the integer `1` for a JSON `true` boolean,
    /// while `PostgreSQL` (`->>`) and `MySQL` (`JSON_UNQUOTE(JSON_EXTRACT(...))`)
    /// return the text string `'true'`.
    const BOOL_TRUE_LITERAL: &'static str = "'true'";
    const JSON_FN_EXTRACT_TEXT: &'static str = "json_extract";
    const TYPE_INTEGER: &'static str = "INTEGER";

    /// Handle different placeholders (`?`, `$1`) in SQL queries
    /// to bind value into a query
    #[must_use]
    fn binder(param_number: usize) -> String {
        format!("${param_number}")
    }

    /// Format the JSON path to extract an attribute
    /// from the `objects.attributes` JSON field
    #[must_use]
    fn format_json_path(attribute_names: &[&str]) -> String {
        "$.".to_owned() + &*attribute_names.join(".")
    }

    #[must_use]
    fn extract_attribute_path(attribute_names: &[&str]) -> String {
        format!(
            "{}(objects.attributes, '{}')",
            Self::JSON_FN_EXTRACT_TEXT,
            Self::format_json_path(attribute_names)
        )
    }

    /// SQL expression sorting objects by creation time. The Initial Date attribute is stored
    /// as a UTC `YYYY-MM-DD HH:MM:SS.fraction +00:00:00` string, which sorts chronologically
    /// as text. Objects without an Initial Date sort last.
    #[must_use]
    fn creation_order_key() -> String {
        format!(
            "COALESCE({}, '')",
            Self::extract_attribute_path(&["InitialDate"])
        )
    }
}

pub(super) struct MySqlPlaceholder;
impl PlaceholderTrait for MySqlPlaceholder {
    const NEEDS_INTEGER_CAST: bool = false;
    const TYPE_INTEGER: &'static str = "UNSIGNED INTEGER";

    fn binder(_param_number: usize) -> String {
        "?".to_owned()
    }

    fn extract_attribute_path(attribute_names: &[&str]) -> String {
        // Use JSON_UNQUOTE(JSON_EXTRACT(...)) for broad MySQL/MariaDB compatibility
        format!(
            "JSON_UNQUOTE(JSON_EXTRACT(objects.attributes, '{}'))",
            Self::format_json_path(attribute_names)
        )
    }
}

/// PostgreSQL-specific placeholder implementation.
///
/// Uses JSONB (binary JSON) instead of JSON for better performance:
/// - **Indexing**: JSONB supports GIN indexes for fast queries on JSON fields
/// - **Query performance**: Binary format allows direct access without reparsing
/// - **Operators**: Rich set of optimized operators (`->`, `->>`, `@>`, `?`, etc.)
/// - **Storage**: Normalized format removes duplicate keys automatically
///
/// While JSONB has slightly slower inserts (due to binary conversion), the query
/// performance improvement is substantial, especially for complex JSON operations
/// like those used in attribute searches and link/name evaluations.
pub(super) struct PgSqlPlaceholder;
impl PlaceholderTrait for PgSqlPlaceholder {
    // We bind numeric parameters as Rust `i64` (see `LocateParam::I64`), so ensure
    // any explicit cast on the JSON-extracted value uses a compatible PostgreSQL type.
    const TYPE_INTEGER: &'static str = "BIGINT";

    // const JSON_NODE_WRAPPING: &'static str = "'object', 'KeyBlock', 'KeyWrappingData'";

    /// For `PostgreSQL`, `json_extract_path_text` expects each path element as a separate
    /// argument (e.g., `json_extract_path_text(json`, '`ApplicationSpecificInformation`', '`ApplicationData`')).
    /// Override `extract_attribute_path` to build a call with multiple quoted args instead
    /// of a single comma-joined string.
    fn extract_attribute_path(attribute_names: &[&str]) -> String {
        // Use -> and ->> operators for robust JSONB path extraction, casting to jsonb
        if attribute_names.is_empty() {
            return "(objects.attributes)::jsonb".to_owned();
        }
        let mut path = String::from("(objects.attributes)::jsonb");
        if let Some((last, heads)) = attribute_names.split_last() {
            for key in heads {
                let _ = write!(path, " -> '{key}'");
            }
            let _ = write!(path, " ->> '{last}'");
        }
        path
    }

    /// `ORDER BY` key: byte-wise comparison, independent of the database collation.
    fn creation_order_key() -> String {
        format!(
            "COALESCE({}, '') COLLATE \"C\"",
            Self::extract_attribute_path(&["InitialDate"])
        )
    }
}

pub(super) struct SqlitePlaceholder;
impl PlaceholderTrait for SqlitePlaceholder {
    /// `SQLite` `json_extract` returns the integer `1` for a JSON `true` value.
    const BOOL_TRUE_LITERAL: &'static str = "1";
}

// We build locate SQL dynamically across multiple DB engines (SQLite/Postgres/MySQL), but we must
// *not* interpolate user-controlled values directly into the SQL string.
//
// This small query builder keeps two things separate:
// - `sql`: the query text with engine-specific placeholders (`?` vs `$1`, `$2`, ...)
// - `params`: a typed list of values to bind later via the DB driver
//
// That separation is needed for:
// - Security: prevents SQL injection by always using bound parameters.
// - Correctness: preserves types (e.g., numeric values stay numeric) so casts like
//   `CAST(json_value AS BIGINT) = $n` behave consistently across engines.
// - Portability: allows placeholder numbering/formatting to vary by engine while keeping one
//   shared query-construction path.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum LocateParam {
    Text(String),
    I64(i64),
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct LocateQuery {
    pub(super) sql: String,
    pub(super) params: Vec<LocateParam>,
    /// The query reads the `object_attributes` index. On SQLite only such a query waits for
    /// the deferred index rows; tag, owner and state filters are served by tables written in
    /// the create transaction.
    pub(super) uses_attribute_index: bool,
}

struct LocateQueryBuilder<P: PlaceholderTrait> {
    params: Vec<LocateParam>,
    uses_attribute_index: bool,
    _phantom: core::marker::PhantomData<P>,
}

impl<P: PlaceholderTrait> LocateQueryBuilder<P> {
    const fn new() -> Self {
        Self {
            params: Vec::new(),
            uses_attribute_index: false,
            _phantom: core::marker::PhantomData,
        }
    }

    fn bind_text(&mut self, value: impl Into<String>) -> String {
        self.params.push(LocateParam::Text(value.into()));
        P::binder(self.params.len())
    }

    fn bind_i64(&mut self, value: i64) -> String {
        self.params.push(LocateParam::I64(value));
        P::binder(self.params.len())
    }

    fn finish(self, sql: String) -> LocateQuery {
        LocateQuery {
            sql,
            params: self.params,
            uses_attribute_index: self.uses_attribute_index,
        }
    }
}

/// SQL of one predicate on the `object_attributes` row aliased `alias`; `None` when any row
/// matches. Values are always bound, never interpolated.
fn predicate_sql<P: PlaceholderTrait>(
    qb: &mut LocateQueryBuilder<P>,
    alias: &str,
    pred: &Predicate,
) -> Option<String> {
    match pred {
        Predicate::Eq(value) => Some(format!("{alias}.value = {}", qb.bind_text(value.as_str()))),
        Predicate::Range { min, max } => {
            let min = qb.bind_i64(*min);
            let max = qb.bind_i64(*max);
            Some(format!(
                "{alias}.num IS NOT NULL AND {alias}.num BETWEEN {min} AND {max}"
            ))
        }
        // explicit `num IS NOT NULL` for the partial `(name, num, …)` index, so its use does not
        // depend on the planner inferring it; NULL never satisfied these predicates anyway
        Predicate::MaskAll(mask) => {
            let and = qb.bind_i64(*mask);
            let eq = qb.bind_i64(*mask);
            Some(format!(
                "{alias}.num IS NOT NULL AND ({alias}.num & {and}) = {eq}"
            ))
        }
        Predicate::NumGe(x) => Some(format!(
            "{alias}.num IS NOT NULL AND {alias}.num >= {}",
            qb.bind_i64(*x)
        )),
        Predicate::Exists => None,
        Predicate::Never => Some("1 = 0".to_owned()),
    }
}

/// Appends attribute-based WHERE conditions to `query`, using `AND` or `WHERE` as
/// determined by `where_added`.  Returns the updated `where_added` flag.
///
/// The unique identifier is a condition on `objects.id`. Every other requested attribute, and
/// every date range, is a [`Criterion`] evaluated on the `object_attributes` index with one
/// `objects.id IN (SELECT …)` probe: the first leaf is looked up by `(name, value)` and the
/// other leaves of the same structure are joined on the same instance. Bind order follows the
/// text order of the placeholders, which MySQL (`?`) requires.
///
/// This helper is shared by [`query_from_attributes`] (caller always sets
/// `where_added = true` because the user-ownership `WHERE` clause is already present)
/// and [`query_all_from_attributes`] (caller tracks `where_added` from state filter).
fn apply_attribute_conditions<P: PlaceholderTrait>(
    qb: &mut LocateQueryBuilder<P>,
    query: &mut String,
    mut where_added: bool,
    attributes: Option<&Attributes>,
    vendor_id: &str,
    date_ranges: &[LocateDateRange],
) -> DbResult<bool> {
    if let Some(UniqueIdentifier::TextString(id)) =
        attributes.and_then(|a| a.unique_identifier.as_ref())
    {
        let keyword = if where_added { "AND" } else { "WHERE" };
        where_added = true;
        let id_bind = qb.bind_text(id.as_str());
        let _ = write!(query, " {keyword} objects.id = {id_bind}");
    }

    let default_attributes = Attributes::default();
    for criterion in criteria(
        attributes.unwrap_or(&default_attributes),
        vendor_id,
        date_ranges,
    )? {
        let mut leaves = criterion.leaves.iter();
        let Some(first) = leaves.next() else {
            continue;
        };
        let mut joins = String::new();
        for (k, leaf) in leaves.enumerate() {
            let alias = format!("a{}", k + 1);
            let _ = write!(
                joins,
                " JOIN object_attributes {alias} ON {alias}.id = a0.id AND {alias}.inst = a0.inst \
                 AND {alias}.name = {}",
                qb.bind_text(leaf.name.as_str())
            );
            if let Some(cond) = predicate_sql(qb, &alias, &leaf.pred) {
                let _ = write!(joins, " AND {cond}");
            }
        }
        let keyword = if where_added { "AND" } else { "WHERE" };
        where_added = true;
        qb.uses_attribute_index = true;
        let _ = write!(
            query,
            " {keyword} objects.id IN (SELECT a0.id FROM object_attributes a0{joins} WHERE \
             a0.name = {}",
            qb.bind_text(first.name.as_str())
        );
        if let Some(cond) = predicate_sql(qb, "a0", &first.pred) {
            let _ = write!(query, " AND {cond}");
        }
        query.push(')');
    }
    Ok(where_added)
}

/// Build `SELECT … FROM objects` with one `INNER JOIN tags` per searched tag.
///
/// Each tag join probes `UNIQUE (id, tag)`, so it matches at most one row per
/// object: no duplicates, and the planner can start from the rarest tag instead
/// of aggregating every row of every searched tag.
fn select_from_objects<P: PlaceholderTrait>(
    qb: &mut LocateQueryBuilder<P>,
    attributes: Option<&Attributes>,
    vendor_id: &str,
) -> String {
    let creation_key = P::creation_order_key();
    let mut query = format!(
        "SELECT objects.id as id, objects.state as state, objects.attributes as attrs, \
         {creation_key} as creation_key FROM objects"
    );
    if let Some(attributes) = attributes {
        // `get_tags` returns a `HashSet`: sort the tags so that the same search
        // always yields the same SQL text, which keeps prepared-statement caches
        // (e.g. SQLite `prepare_cached`) effective and query logs comparable.
        let mut tags: Vec<String> = attributes.get_tags(vendor_id).into_iter().collect();
        tags.sort_unstable();
        for (i, tag) in tags.into_iter().enumerate() {
            let tag = qb.bind_text(tag);
            let _ = write!(
                query,
                " INNER JOIN tags t{i} ON t{i}.id = objects.id AND t{i}.tag = {tag}"
            );
        }
    }
    query
}

/// Append the state filter: an exact match when `state` is set, otherwise the
/// destroyed-object filter from `options`. Returns the updated `where_added` flag.
fn apply_state_condition<P: PlaceholderTrait>(
    qb: &mut LocateQueryBuilder<P>,
    query: &mut String,
    where_added: bool,
    state: Option<State>,
    options: &FindOptions,
) -> bool {
    let keyword = if where_added { "AND" } else { "WHERE" };
    if let Some(state) = state {
        let state_s: &'static str = state.into();
        let _ = write!(
            query,
            " {keyword} objects.state = {}",
            qb.bind_text(state_s)
        );
        true
    } else {
        let (operator, should_filter) = match options.destroyed {
            DestroyedFilter::Include => ("", false),
            DestroyedFilter::Exclude => ("NOT IN", true),
            DestroyedFilter::Only => ("IN", true),
        };
        if should_filter {
            let destroyed: &'static str = State::Destroyed.into();
            let destroyed_compromised: &'static str = State::Destroyed_Compromised.into();
            let _ = write!(
                query,
                " {keyword} objects.state {operator} ({}, {})",
                qb.bind_text(destroyed),
                qb.bind_text(destroyed_compromised)
            );
            true
        } else {
            where_added
        }
    }
}

/// Append a deterministic `ORDER BY` and `LIMIT` when `options.limit` is set. Must be the
/// last clause: without an order, pages taken as `offset + max` rows could skip or repeat
/// objects between requests. Objects are returned newest first (KMIP 2.1 §6.1.28: Locate
/// results are in descending order of creation), the UID breaking ties.
fn apply_limit<P: PlaceholderTrait>(
    qb: &mut LocateQueryBuilder<P>,
    query: &mut String,
    options: &FindOptions,
) {
    if let Some(limit) = options.limit {
        let limit = qb.bind_i64(i64::try_from(limit).unwrap_or(i64::MAX));
        let _ = write!(query, " ORDER BY creation_key DESC, id LIMIT {limit}");
    }
}

/// Build the query searching the objects the `user` owns or (unless
/// `user_must_be_owner`) has been granted an access right on, and possibly
/// matching `attributes` and `state`, restricted by `options`.
///
/// Returns the SQL text with engine-specific placeholders and the values to bind.
pub(super) fn query_from_attributes<P: PlaceholderTrait>(
    attributes: Option<&Attributes>,
    state: Option<State>,
    user: &str,
    user_must_be_owner: bool,
    vendor_id: &str,
    options: &FindOptions,
) -> DbResult<LocateQuery> {
    let mut qb = LocateQueryBuilder::<P>::new();
    let mut query = select_from_objects(&mut qb, attributes, vendor_id);

    if user_must_be_owner {
        let _ = write!(query, " WHERE objects.owner = {}", qb.bind_text(user));
    } else {
        // The owner, or a user holding a grant, either directly or via the
        // wildcard user `*` (a grant to `*` is inherited by every user). An
        // `EXISTS` probe of `UNIQUE (id, userid)` cannot repeat an object, unlike
        // a join that could match both the direct and the wildcard grant.
        let _ = write!(
            query,
            " WHERE (objects.owner = {} OR EXISTS (SELECT 1 FROM read_access WHERE \
             read_access.id = objects.id AND read_access.userid IN ({}, {})))",
            qb.bind_text(user),
            qb.bind_text(user),
            qb.bind_text("*")
        );
    }

    let _ = apply_state_condition(&mut qb, &mut query, true, state, options);
    apply_attribute_conditions::<P>(
        &mut qb,
        &mut query,
        true,
        attributes,
        vendor_id,
        &options.date_ranges,
    )?;
    apply_limit(&mut qb, &mut query, options);

    Ok(qb.finish(query))
}

/// Builds a SQL query for `find_all`: identical to `query_from_attributes` but with **no**
/// user-ownership or `read_access` filter. Only call this from `CryptoOfficer` code paths.
pub(super) fn query_all_from_attributes<P: PlaceholderTrait>(
    attributes: Option<&Attributes>,
    state: Option<State>,
    vendor_id: &str,
    options: &FindOptions,
) -> DbResult<LocateQuery> {
    let mut qb = LocateQueryBuilder::<P>::new();
    let mut query = select_from_objects(&mut qb, attributes, vendor_id);

    let where_added = apply_state_condition(&mut qb, &mut query, false, state, options);
    apply_attribute_conditions::<P>(
        &mut qb,
        &mut query,
        where_added,
        attributes,
        vendor_id,
        &options.date_ranges,
    )?;
    apply_limit(&mut qb, &mut query, options);

    Ok(qb.finish(query))
}

/// Build the SQL query to find objects by their `RotateName` vendor attribute.
///
/// Optionally filters by `RotateGeneration` (integer equality) directly in SQL.
///
/// Returns a `LocateQuery` with parameterized bindings suitable for all SQL backends.
pub(super) fn find_by_rotate_name_query<P: PlaceholderTrait>(
    name: &str,
    generation: Option<i32>,
    owner: &str,
) -> LocateQuery {
    let mut qb = LocateQueryBuilder::<P>::new();

    let owner_bind = qb.bind_text(owner);
    let name_bind = qb.bind_text(name);
    let rotate_name_extract = P::extract_attribute_path(&["RotateName"]);

    let mut query = format!(
        "SELECT objects.id, objects.attributes FROM objects \
         WHERE objects.owner = {owner_bind} \
         AND {rotate_name_extract} = {name_bind}"
    );

    if let Some(g) = generation {
        let gen_extract = P::extract_attribute_path(&["RotateGeneration"]);
        let gen_bind = qb.bind_i64(i64::from(g));
        if P::NEEDS_INTEGER_CAST {
            query = format!(
                "{query} AND CAST({gen_extract} AS {}) = {gen_bind}",
                P::TYPE_INTEGER
            );
        } else {
            query = format!("{query} AND CAST({gen_extract} AS SIGNED) = {gen_bind}");
        }
    }

    qb.finish(query)
}

/// Build the SQL query to find objects that are candidates for rotation.
/// Selects active objects, and Pre-Active ones that carry an Activation Date, where
/// `RotateAutomatic = true` and `RotateInterval > 0`. A Pre-Active key only moves to Active
/// lazily, on access, so it would otherwise never be rotated; `is_due_for_rotation` holds it
/// back until its Activation Date has passed.
/// Per KMIP 2.1 §4.48, automatic rotation only occurs when explicitly enabled by the client.
/// The actual "due" check (comparing timestamps) is done in Rust via `is_due_for_rotation`.
///
/// Returns `(id, owner, attributes)` rows so the auto-rotation scheduler can issue a
/// Re-Key on behalf of the correct owner without needing an additional DB round-trip.
#[must_use]
pub(super) fn find_due_for_rotation_query<P: PlaceholderTrait>() -> String {
    let interval_extract = P::extract_attribute_path(&["RotateInterval"]);
    let activation_extract = P::extract_attribute_path(&["ActivationDate"]);
    let auto_extract = P::extract_attribute_path(&["RotateAutomatic"]);
    let cast_and_compare = if P::NEEDS_INTEGER_CAST {
        format!("CAST({interval_extract} AS {}) > 0", P::TYPE_INTEGER)
    } else {
        // MySQL: CAST with SIGNED for correct numeric comparison
        format!("CAST({interval_extract} AS SIGNED) > 0")
    };
    format!(
        "SELECT objects.id, objects.owner, objects.attributes FROM objects \
         WHERE (objects.state = 'Active' \
                OR (objects.state = 'PreActive' AND {activation_extract} IS NOT NULL)) \
         AND {auto_extract} = {} \
         AND {interval_extract} IS NOT NULL \
         AND {cast_and_compare}",
        P::BOOL_TRUE_LITERAL
    )
}

/// Determine whether a key object (already known to have `rotate_interval > 0`)
/// is past its scheduled rotation time.
///
/// The next rotation time is computed as (KMIP 2.1 §4.51):
/// - `rotate_date + rotate_interval` if `rotate_date` is set (last rotation timestamp)
/// - `initial_date + rotate_interval` otherwise (first rotation from creation)
///
/// `rotate_offset` plays no part: it is the Offset of the re-key (KMIP 2.1 §4.54), applied to
/// the replacement's dates.
///
/// Returns `true` if `now >= next_rotation_time`. Returns `false` when the schedule leaves the
/// supported date range, or while the Activation Date is still in the future.
pub(crate) fn is_due_for_rotation(attrs: &Attributes, now: time::OffsetDateTime) -> bool {
    // A Pre-Active key joins the schedule once its Activation Date has passed: Re-key only
    // accepts Active, Deactivated and Compromised keys, and the key turns Active at that date
    // (KMIP 2.1 §4.57). Server policy: §4.51 itself does not condition rotation on the state.
    if attrs.activation_date.is_some_and(|date| date > now) {
        return false;
    }
    let interval_secs = match attrs.rotate_interval {
        Some(secs) if secs > 0 => secs,
        _ => return false,
    };
    let interval = time::Duration::seconds(interval_secs);

    let next_rotation = if let Some(last_rotate) = attrs.rotate_date {
        last_rotate.checked_add(interval)
    } else if let Some(initial) = attrs.initial_date {
        initial.checked_add(interval)
    } else {
        // No anchor date available — cannot determine schedule
        return false;
    };

    // A schedule outside the supported date range (stored before the bound) is never due.
    next_rotation.is_some_and(|next| now >= next)
}

/// Keep the `(uid, owner)` of the `(uid, owner, attributes)` rows that are due
/// for rotation at `now` (see [`is_due_for_rotation`]).
pub(super) fn filter_due_for_rotation(
    rows: impl IntoIterator<Item = (String, String, Attributes)>,
    now: time::OffsetDateTime,
) -> Vec<(String, String)> {
    rows.into_iter()
        .filter(|(_, _, attrs)| is_due_for_rotation(attrs, now))
        .map(|(uid, owner, _)| (uid, owner))
        .collect()
}

#[cfg(test)]
mod tests {
    use cosmian_kmip::kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN,
        kmip_attributes::Attributes,
        kmip_operations::LocateDateRange,
        kmip_types::{
            Name, NameType, RotateName, RotateNameType, VendorAttribute, VendorAttributeValue,
        },
    };
    use cosmian_kms_interfaces::{DestroyedFilter, FindOptions};
    use time::OffsetDateTime;

    use super::{
        LocateParam, MySqlPlaceholder, PgSqlPlaceholder, SqlitePlaceholder,
        filter_due_for_rotation, query_all_from_attributes, query_from_attributes,
    };

    fn tagged_attributes() -> Attributes {
        let mut attributes = Attributes::default();
        // Setting two string tags cannot fail; the error arm is unreachable.
        match attributes.set_tags(VENDOR_ID_COSMIAN, ["a", "b"]) {
            Ok(()) => attributes,
            Err(_) => Attributes::default(),
        }
    }

    fn text(value: &str) -> LocateParam {
        LocateParam::Text(value.to_owned())
    }

    fn vendor_filter(name: &str, value: &str) -> Attributes {
        let mut attributes = Attributes::default();
        attributes.add_vendor_attribute(VendorAttribute {
            vendor_identification: "acme".to_owned(),
            attribute_name: name.to_owned(),
            attribute_value: VendorAttributeValue::TextString(value.to_owned()),
        });
        attributes
    }

    #[test]
    fn pg_query_joins_per_tag_and_uses_numbered_placeholders() {
        let query = query_from_attributes::<PgSqlPlaceholder>(
            Some(&tagged_attributes()),
            None,
            "alice",
            false,
            VENDOR_ID_COSMIAN,
            &FindOptions {
                limit: Some(1000),
                destroyed: DestroyedFilter::Exclude,
                ..FindOptions::default()
            },
        )
        .expect("test");
        let sql = &query.sql;
        assert!(sql.contains("INNER JOIN tags t0"), "{sql}");
        assert!(sql.contains("INNER JOIN tags t1"), "{sql}");
        assert!(sql.contains("EXISTS (SELECT 1 FROM read_access"), "{sql}");
        assert!(sql.contains("objects.state NOT IN"), "{sql}");
        assert!(sql.contains("LIMIT $"), "{sql}");
        assert!(
            sql.contains("ORDER BY creation_key DESC, id LIMIT"),
            "{sql}"
        );
        assert!(sql.contains("COLLATE \"C\" as creation_key"), "{sql}");
        assert!(!sql.contains('?'), "PG uses numbered placeholders: {sql}");
        assert_eq!(sql.matches('$').count(), query.params.len(), "{sql}");
        // the tags are served by the tags table, not by the attribute index
        assert!(!sql.contains("object_attributes"), "{sql}");
        assert!(!query.uses_attribute_index);
    }

    #[test]
    fn pg_query_default_options_omit_limit_and_exclusion() {
        let query = query_from_attributes::<PgSqlPlaceholder>(
            Some(&tagged_attributes()),
            None,
            "alice",
            false,
            VENDOR_ID_COSMIAN,
            &FindOptions::default(),
        )
        .expect("test");
        assert!(!query.sql.contains("LIMIT"), "{}", query.sql);
        assert!(!query.sql.contains("NOT IN"), "{}", query.sql);
    }

    #[test]
    fn tag_joins_are_bound_in_sorted_order() {
        let query = query_from_attributes::<PgSqlPlaceholder>(
            Some(&tagged_attributes()),
            None,
            "alice",
            false,
            VENDOR_ID_COSMIAN,
            &FindOptions::default(),
        )
        .expect("test");
        // Tags are bound first (t0, t1, …), in sorted order whatever the
        // iteration order of the tag set.
        assert_eq!(
            query.params.get(..2),
            Some(&[text("a"), text("b")][..]),
            "{}",
            query.sql
        );
    }

    #[test]
    fn mysql_query_uses_question_placeholders() {
        let query = query_from_attributes::<MySqlPlaceholder>(
            Some(&tagged_attributes()),
            None,
            "alice",
            false,
            VENDOR_ID_COSMIAN,
            &FindOptions {
                limit: Some(10),
                destroyed: DestroyedFilter::Exclude,
                ..FindOptions::default()
            },
        )
        .expect("test");
        let sql = &query.sql;
        // `$` still appears in JSON paths such as `'$.InitialDate'`; only `$n` is a placeholder.
        assert!(
            !(1..=query.params.len()).any(|i| sql.contains(&format!("${i}"))),
            "MySQL uses `?`: {sql}"
        );
        assert!(sql.contains("INNER JOIN tags t0"), "{sql}");
        assert!(sql.contains("LIMIT ?"), "{sql}");
        assert_eq!(sql.matches('?').count(), query.params.len(), "{sql}");
    }

    #[test]
    fn sqlite_query_uses_numbered_placeholders() {
        let query = query_from_attributes::<SqlitePlaceholder>(
            Some(&tagged_attributes()),
            None,
            "alice",
            false,
            VENDOR_ID_COSMIAN,
            &FindOptions {
                limit: Some(10),
                destroyed: DestroyedFilter::Exclude,
                ..FindOptions::default()
            },
        )
        .expect("test");
        let sql = &query.sql;
        assert!(
            !sql.contains('?'),
            "SQLite uses $n (converted later): {sql}"
        );
        assert!(sql.contains("INNER JOIN tags t0"), "{sql}");
        assert!(sql.contains("LIMIT $"), "{sql}");
    }

    #[test]
    fn vendor_attribute_is_one_indexed_equality_probe() {
        let query = query_all_from_attributes::<PgSqlPlaceholder>(
            Some(&vendor_filter("department", "finance")),
            None,
            VENDOR_ID_COSMIAN,
            &FindOptions::default(),
        )
        .expect("test");
        assert!(
            query.sql.contains(
                " WHERE objects.id IN (SELECT a0.id FROM object_attributes a0 WHERE \
                 a0.name = $1 AND a0.value = $2)"
            ),
            "{}",
            query.sql
        );
        assert_eq!(
            query.params,
            vec![
                text("Attribute:4:acme:department"),
                text("TextString:finance")
            ]
        );
    }

    /// The leaves of one requested Name must hit one stored instance, and MySQL's positional `?`
    /// requires the binds in the text order of the placeholders (join before the anchor row).
    #[test]
    fn name_leaves_join_on_the_same_instance_and_bind_in_text_order() {
        let attributes = Attributes {
            name: Some(vec![Name {
                name_type: NameType::URI,
                name_value: "n1".to_owned(),
            }]),
            ..Attributes::default()
        };
        let query = query_all_from_attributes::<MySqlPlaceholder>(
            Some(&attributes),
            None,
            VENDOR_ID_COSMIAN,
            &FindOptions::default(),
        )
        .expect("test");
        assert!(
            query.sql.contains(
                "JOIN object_attributes a1 ON a1.id = a0.id AND a1.inst = a0.inst AND a1.name = ? \
                 AND a1.value = ? WHERE a0.name = ? AND a0.value = ?"
            ),
            "{}",
            query.sql
        );
        assert_eq!(query.params.len(), 4);
        // join leaf first, anchor leaf last: each name is followed by its value
        for pair in query.params.chunks(2) {
            match pair {
                [LocateParam::Text(name), LocateParam::Text(value)] => assert_eq!(
                    (name.as_str(), value.as_str()),
                    if name == "Name.NameType" {
                        ("Name.NameType", "URI")
                    } else {
                        ("Name.NameValue", "n1")
                    }
                ),
                other => panic!("unexpected binds {other:?}"),
            }
        }
    }

    #[test]
    fn date_range_is_an_inclusive_numeric_probe_even_without_attributes() {
        let start = OffsetDateTime::from_unix_timestamp(1000).unwrap_or(OffsetDateTime::UNIX_EPOCH);
        let end = OffsetDateTime::from_unix_timestamp(2000).unwrap_or(OffsetDateTime::UNIX_EPOCH);
        let query = query_all_from_attributes::<PgSqlPlaceholder>(
            None,
            None,
            VENDOR_ID_COSMIAN,
            &FindOptions {
                date_ranges: vec![LocateDateRange {
                    attribute_name: "ActivationDate".to_owned(),
                    start,
                    end,
                }],
                ..FindOptions::default()
            },
        )
        .expect("test");
        assert!(
            query
                .sql
                .contains("a0.name = $1 AND a0.num IS NOT NULL AND a0.num BETWEEN $2 AND $3"),
            "{}",
            query.sql
        );
        assert_eq!(
            query.params,
            vec![
                text("ActivationDate"),
                LocateParam::I64(1000),
                LocateParam::I64(2000)
            ]
        );
    }

    #[test]
    fn filter_due_for_rotation_keeps_only_due_rows() {
        let now = time::OffsetDateTime::now_utc();
        let due = Attributes {
            rotate_interval: Some(10),
            rotate_date: Some(now - time::Duration::seconds(20)),
            ..Attributes::default()
        };
        let not_due = Attributes {
            rotate_interval: Some(10),
            rotate_date: Some(now),
            ..Attributes::default()
        };
        let rows = vec![
            ("a".to_owned(), "alice".to_owned(), due),
            ("b".to_owned(), "bob".to_owned(), not_due),
            ("c".to_owned(), "carol".to_owned(), Attributes::default()),
        ];
        assert_eq!(
            filter_due_for_rotation(rows, now),
            vec![("a".to_owned(), "alice".to_owned())]
        );
    }

    #[test]
    fn filter_due_for_rotation_waits_for_the_activation_date() {
        let now = time::OffsetDateTime::now_utc();
        let mut attrs = Attributes {
            rotate_interval: Some(10),
            rotate_date: Some(now - time::Duration::seconds(20)),
            activation_date: Some(now + time::Duration::hours(1)),
            ..Attributes::default()
        };
        let row = |attrs: &Attributes| vec![("a".to_owned(), "alice".to_owned(), attrs.clone())];
        assert_eq!(
            filter_due_for_rotation(row(&attrs), now),
            Vec::<(String, String)>::new()
        );
        attrs.activation_date = Some(now - time::Duration::hours(1));
        assert_eq!(
            filter_due_for_rotation(row(&attrs), now),
            vec![("a".to_owned(), "alice".to_owned())]
        );
    }

    #[test]
    fn filter_due_for_rotation_skips_out_of_range_schedules() {
        let now = time::OffsetDateTime::now_utc();
        let rows = vec![(
            "a".to_owned(),
            "alice".to_owned(),
            Attributes {
                rotate_interval: Some(i64::MAX),
                rotate_date: Some(now),
                ..Attributes::default()
            },
        )];
        assert_eq!(
            filter_due_for_rotation(rows, now),
            Vec::<(String, String)>::new()
        );
    }

    /// The Rotate Offset is the re-key Offset, not a delay of the first rotation.
    #[test]
    fn filter_due_for_rotation_ignores_the_rotate_offset() {
        let now = time::OffsetDateTime::now_utc();
        let rows = vec![(
            "a".to_owned(),
            "alice".to_owned(),
            Attributes {
                rotate_interval: Some(10),
                rotate_offset: Some(3600),
                initial_date: Some(now - time::Duration::seconds(20)),
                ..Attributes::default()
            },
        )];
        assert_eq!(
            filter_due_for_rotation(rows, now),
            vec![("a".to_owned(), "alice".to_owned())]
        );
    }

    #[test]
    fn locate_query_filters_by_rotate_name_through_the_index() {
        let opts = FindOptions::default();
        let exact = Attributes {
            rotate_name: Some(RotateName::text("fixture-rotate")),
            ..Attributes::default()
        };
        let query = query_all_from_attributes::<SqlitePlaceholder>(
            Some(&exact),
            None,
            VENDOR_ID_COSMIAN,
            &opts,
        )
        .expect("test");
        assert!(query.sql.contains("a0.value ="), "{}", query.sql);
        assert!(query.params.contains(&text("RotateName")));
        assert!(query.params.contains(&text("fixture-rotate")));

        // Type-only filter: presence of the attribute. URI: nothing is stored with that type.
        for (rotate_name, expected, with_value) in [
            (
                RotateName::type_only(RotateNameType::UninterpretedTextString),
                "WHERE a0.name = $1)",
                false,
            ),
            (
                RotateName::type_only(RotateNameType::URI),
                "WHERE a0.name = $1 AND 1 = 0)",
                false,
            ),
            (
                RotateName::new("fixture-rotate", RotateNameType::URI),
                "WHERE a0.name = $1 AND 1 = 0)",
                false,
            ),
        ] {
            let attrs = Attributes {
                rotate_name: Some(rotate_name.clone()),
                ..Attributes::default()
            };
            let query = query_all_from_attributes::<PgSqlPlaceholder>(
                Some(&attrs),
                None,
                VENDOR_ID_COSMIAN,
                &opts,
            )
            .expect("test");
            assert!(
                query.sql.contains(expected),
                "{rotate_name:?}: sql: {}",
                query.sql
            );
            assert_eq!(
                query.params.contains(&text("fixture-rotate")),
                with_value,
                "{rotate_name:?}"
            );
        }
    }
}
