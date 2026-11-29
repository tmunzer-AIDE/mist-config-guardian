//! Shared serialization helpers for stored documents.

use bson::DateTime;
use mongodb::IndexModel;
use mongodb::options::IndexOptions;
use serde::Serializer;
use serde::de::DeserializeOwned;
use serde::ser::Serialize;
use std::time::Duration;

/// A typed document stored in one collection.
pub trait StoredDocument: Serialize + DeserializeOwned + Send + Sync + Unpin + 'static {
    /// The collection name, as Beanie's `Settings.name`.
    const COLLECTION: &'static str;
    /// The indexes the Python backend declares, under the names MongoDB already holds.
    fn indexes() -> Vec<IndexModel>;
}

/// Write an integer as PyMongo writes a Python `int`.
pub fn py_int<S: Serializer>(value: &i64, serializer: S) -> Result<S::Ok, S::Error> {
    match i32::try_from(*value) {
        Ok(small) => serializer.serialize_i32(small),
        Err(_) => serializer.serialize_i64(*value),
    }
}

/// [`py_int`] for an optional integer.
pub fn py_int_opt<S: Serializer>(value: &Option<i64>, serializer: S) -> Result<S::Ok, S::Error> {
    match value {
        Some(v) => py_int(v, serializer),
        None => serializer.serialize_none(),
    }
}

/// The current time at BSON precision, for fields Python fills with `utc_now()`.
pub fn now() -> DateTime {
    DateTime::now()
}

pub(crate) fn zero() -> i64 {
    0
}

pub(crate) fn yes() -> bool {
    true
}

/// Declare a string enumeration stored under fixed spellings.
#[macro_export]
macro_rules! str_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
        pub enum $name {
            $($(#[$vmeta])* #[serde(rename = $text)] $variant),+
        }

        impl $name {
            /// The stored spelling.
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }
    };
}

/// One index key and its direction.
pub type Key = (&'static str, i32);

/// An index named as PyMongo names it when no name is given (`field_1_other_-1`), or with an explicit name.
pub fn index(keys: &[Key], name: Option<&str>) -> IndexSpec {
    let generated = keys
        .iter()
        .map(|(k, d)| format!("{k}_{d}"))
        .collect::<Vec<_>>()
        .join("_");
    IndexSpec {
        keys: keys.iter().map(|(k, d)| (k.to_string(), *d)).collect(),
        name: name.map(str::to_string).unwrap_or(generated),
        unique: false,
        expire_after: None,
        partial: None,
    }
}

/// An index under construction.
#[derive(Debug, Clone)]
pub struct IndexSpec {
    keys: Vec<(String, i32)>,
    name: String,
    unique: bool,
    expire_after: Option<Duration>,
    partial: Option<bson::Document>,
}

impl IndexSpec {
    pub fn unique(mut self) -> Self {
        self.unique = true;
        self
    }

    /// A TTL index, `expireAfterSeconds`.
    pub fn ttl(mut self, seconds: u64) -> Self {
        self.expire_after = Some(Duration::from_secs(seconds));
        self
    }

    pub fn partial(mut self, filter: bson::Document) -> Self {
        self.partial = Some(filter);
        self
    }

    pub fn build(self) -> IndexModel {
        let mut keys = bson::Document::new();
        for (k, d) in self.keys {
            keys.insert(k, d);
        }
        let options = IndexOptions::builder()
            .name(self.name)
            .unique(if self.unique { Some(true) } else { None })
            .expire_after(self.expire_after)
            .partial_filter_expression(self.partial)
            .build();
        IndexModel::builder().keys(keys).options(options).build()
    }
}

/// An id Python stores in JSON mode, as its hex string; either form is read back.
pub mod hex_id {
    use bson::oid::ObjectId;
    use serde::{Deserialize, Deserializer, Serializer};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Stored {
        Id(ObjectId),
        Hex(String),
    }

    fn parse<E: serde::de::Error>(stored: Stored) -> Result<ObjectId, E> {
        match stored {
            Stored::Id(id) => Ok(id),
            Stored::Hex(hex) => ObjectId::parse_str(&hex).map_err(E::custom),
        }
    }

    pub fn serialize<S: Serializer>(id: &ObjectId, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&id.to_hex())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ObjectId, D::Error> {
        parse(Stored::deserialize(deserializer)?)
    }

    /// The same for an optional id, stored as `null` when absent.
    pub mod option {
        use super::{Stored, parse};
        use bson::oid::ObjectId;
        use serde::{Deserialize, Deserializer, Serializer};

        pub fn serialize<S: Serializer>(
            id: &Option<ObjectId>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match id {
                Some(id) => serializer.serialize_str(&id.to_hex()),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<ObjectId>, D::Error> {
            Option::<Stored>::deserialize(deserializer)?
                .map(parse)
                .transpose()
        }
    }
}
