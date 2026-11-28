//! MongoDB access for the Rust backend.
//!
//! Every collection the Python backend writes has a typed document here, with the same field names, the same
//! defaults and the same indexes. Two rules keep stored documents identical whichever backend wrote them:
//!
//! - Integers are written the way PyMongo writes a Python `int`: as a 32-bit integer when the value fits and as a
//!   64-bit one otherwise (see [`common::py_int`]).
//! - Optional fields are written as `null`, never left out, because Pydantic writes every field.
//!
//! [`roundtrip`] checks the first rule and the field coverage on real data: it decodes a stored document into its
//! type, encodes it again and reports every difference.

// Enums are declared through `str_enum!`, which cannot carry `#[default]`, so their defaults are written by hand.
#![allow(clippy::derivable_impls)]

pub mod common;
pub mod documents;
pub mod roundtrip;
pub mod store;

pub use common::StoredDocument;
pub use store::Store;
