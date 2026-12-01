//! Request bodies read and refused as FastAPI and Pydantic do: a 422 whose `detail` lists each error with its
//! `type` and `loc` (`["body", field]`), in the order the model declares its fields, every error reported at once.
//!
//! The messages follow Pydantic's wording for the kinds that occur; clients act on `type` and `loc`.

use super::ApiError;
use axum::body::Bytes;
use axum::http::HeaderMap;
use serde_json::{Map, Value, json};

/// A request body as FastAPI holds it between reading and validation.
#[derive(Debug, Clone)]
pub enum Body {
    /// No bytes at all.
    Missing,
    /// Bytes that were not declared as JSON, kept as text.
    Raw(String),
    /// A decoded JSON document.
    Json(Value),
}

/// Read a body as FastAPI does before anything else runs: only malformed JSON is refused here, ahead of the
/// route's dependencies; every other problem with it is a validation error reported after them.
pub fn parse_body(headers: &HeaderMap, bytes: &Bytes) -> Result<Body, ApiError> {
    if bytes.is_empty() {
        return Ok(Body::Missing);
    }
    // Strict content types: a body without one, or with a type that is not JSON, stays raw bytes.
    let is_json = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|value| {
            let essence = value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            essence == "application/json"
                || (essence.starts_with("application/") && essence.ends_with("+json"))
        });
    if !is_json {
        return Ok(Body::Raw(String::from_utf8_lossy(bytes).into_owned()));
    }
    serde_json::from_slice(bytes).map(Body::Json).map_err(|e| {
        // Python reports the character offset where decoding stopped.
        let text = String::from_utf8_lossy(bytes);
        let mut offset = 0usize;
        if e.is_eof() {
            // Python stops at the end of the text when it ends too early.
            offset = text.chars().count();
        }
        for (index, line) in text.split('\n').enumerate().take_while(|_| !e.is_eof()) {
            if index + 1 == e.line() {
                offset += e.column().saturating_sub(1);
                break;
            }
            offset += line.chars().count() + 1;
        }
        ApiError::Validation(vec![error(
            "json_invalid",
            json!(["body", offset]),
            "JSON decode error",
            json!({}),
            Some(json!({ "error": e.to_string() })),
        )])
    })
}

static NULL: Value = Value::Null;

/// One Pydantic error object.
pub fn error(kind: &str, loc: Value, msg: &str, input: Value, ctx: Option<Value>) -> Value {
    let mut item = Map::new();
    item.insert("type".into(), json!(kind));
    item.insert("loc".into(), loc);
    item.insert("msg".into(), json!(msg));
    item.insert("input".into(), input);
    if let Some(ctx) = ctx {
        item.insert("ctx".into(), ctx);
    }
    Value::Object(item)
}

/// Field-by-field validation of one model, collecting every error.
pub struct Model<'a> {
    location: Vec<Value>,
    fields: Option<&'a Map<String, Value>>,
    input: &'a Value,
    errors: Vec<Value>,
}

impl<'a> Model<'a> {
    /// A request body validated as a model.
    pub fn body(body: &'a Body) -> Self {
        let refused = |kind: &str, msg: &str, input: Value| Self {
            location: vec![json!("body")],
            fields: None,
            input: &NULL,
            errors: vec![error(kind, json!(["body"]), msg, input, None)],
        };
        match body {
            Body::Json(value) => Self::at("body", value),
            Body::Missing => refused("missing", "Field required", Value::Null),
            Body::Raw(text) => refused(
                "model_attributes_type",
                "Input should be a valid dictionary or object to extract fields from",
                json!(text),
            ),
        }
    }

    /// Fields read from `location` (`"body"` or `"query"`).
    pub fn at(location: &'static str, value: &'a Value) -> Self {
        Self::located(vec![json!(location)], value)
    }

    fn located(location: Vec<Value>, value: &'a Value) -> Self {
        let mut model = Self {
            location,
            fields: value.as_object(),
            input: value,
            errors: Vec::new(),
        };
        if model.fields.is_none() {
            model.errors.push(error(
                "model_attributes_type",
                Value::Array(model.location.clone()),
                "Input should be a valid dictionary or object to extract fields from",
                value.clone(),
                None,
            ));
        }
        model
    }

    fn loc(&self, name: &str) -> Value {
        let mut loc = self.location.clone();
        loc.push(json!(name));
        Value::Array(loc)
    }

    fn push(&mut self, kind: &str, name: &str, msg: &str, input: Value, ctx: Option<Value>) {
        let loc = self.loc(name);
        self.errors.push(error(kind, loc, msg, input, ctx));
    }

    fn present(&mut self, name: &str, required: bool) -> Option<&'a Value> {
        let fields = self.fields?;
        match fields.get(name) {
            Some(value) => Some(value),
            None => {
                if required {
                    let input = self.input.clone();
                    self.push("missing", name, "Field required", input, None);
                }
                None
            }
        }
    }

    fn text(&mut self, name: &str, value: &'a Value) -> Option<&'a str> {
        match value.as_str() {
            Some(s) => Some(s),
            None => {
                self.push(
                    "string_type",
                    name,
                    "Input should be a valid string",
                    value.clone(),
                    None,
                );
                None
            }
        }
    }

    fn bounded(&mut self, name: &str, text: &str, min: usize, max: usize, secret: bool) -> bool {
        let length = text.chars().count();
        let (short, long) = if secret {
            ("too_short", "too_long")
        } else {
            ("string_too_short", "string_too_long")
        };
        let input = if secret {
            json!("**********")
        } else {
            json!(text)
        };
        if length < min {
            let msg = if secret {
                format!(
                    "Value should have at least {min} item{} after validation, not {length}",
                    if min == 1 { "" } else { "s" }
                )
            } else {
                format!(
                    "String should have at least {min} character{}",
                    if min == 1 { "" } else { "s" }
                )
            };
            let ctx = if secret {
                json!({ "field_type": "Value", "min_length": min, "actual_length": length })
            } else {
                json!({ "min_length": min })
            };
            self.push(short, name, &msg, input, Some(ctx));
            return false;
        }
        if length > max {
            let msg = if secret {
                format!(
                    "Value should have at most {max} item{} after validation, not {length}",
                    if max == 1 { "" } else { "s" }
                )
            } else {
                format!("String should have at most {max} characters")
            };
            let ctx = if secret {
                json!({ "field_type": "Value", "max_length": max, "actual_length": length })
            } else {
                json!({ "max_length": max })
            };
            self.push(long, name, &msg, input, Some(ctx));
            return false;
        }
        true
    }

    /// A required `str` with length bounds.
    pub fn string(&mut self, name: &str, min: usize, max: usize) -> Option<String> {
        let value = self.present(name, true)?;
        let text = self.text(name, value)?;
        self.bounded(name, text, min, max, false)
            .then(|| text.to_string())
    }

    /// An optional `str | None` with length bounds applied to a given string.
    pub fn optional_string(
        &mut self,
        name: &str,
        min: usize,
        max: usize,
    ) -> Option<Option<String>> {
        match self.present(name, false) {
            None | Some(Value::Null) => Some(None),
            Some(value) => {
                let text = self.text(name, value)?;
                self.bounded(name, text, min, max, false)
                    .then(|| Some(text.to_string()))
            }
        }
    }

    /// A required `SecretStr`, with length bounds when the model declares them.
    pub fn secret(&mut self, name: &str, min: usize, max: usize) -> Option<String> {
        let value = self.present(name, true)?;
        let text = self.text(name, value)?;
        self.bounded(name, text, min, max, true)
            .then(|| text.to_string())
    }

    /// A required `EmailStr`, returned in Pydantic's normalized form.
    pub fn email(&mut self, name: &str) -> Option<String> {
        let value = self.present(name, true)?;
        let text = self.text(name, value)?;
        match normalize_email(text) {
            Ok(email) => Some(email),
            Err(reason) => {
                self.push(
                    "value_error",
                    name,
                    &format!("value is not a valid email address: {reason}"),
                    json!(text),
                    Some(json!({ "reason": reason })),
                );
                None
            }
        }
    }

    /// A `Literal[...]` or `StrEnum` field with a default: absent gives `None`, `null` is refused like any other
    /// value that is not one of `choices`.
    pub fn defaulted_choice(
        &mut self,
        name: &str,
        choices: &[&str],
        kind: Choice,
    ) -> Option<Option<String>> {
        match self.present(name, false) {
            None => Some(None),
            Some(value) => self.choice(name, value, choices, kind).map(Some),
        }
    }

    fn choice(
        &mut self,
        name: &str,
        value: &Value,
        choices: &[&str],
        kind: Choice,
    ) -> Option<String> {
        if let Some(text) = value.as_str().filter(|text| choices.contains(text)) {
            return Some(text.to_string());
        }
        let expected = expected(choices);
        let kind = match kind {
            Choice::Literal => "literal_error",
            Choice::Enum => "enum",
        };
        self.push(
            kind,
            name,
            &format!("Input should be {expected}"),
            value.clone(),
            Some(json!({ "expected": expected })),
        );
        None
    }

    /// An `int` query parameter with a default and `ge`/`le` bounds, parsed from its text as Pydantic parses it.
    pub fn query_int(&mut self, name: &str, default: i64, ge: i64, le: Option<i64>) -> Option<i64> {
        let Some(value) = self.present(name, false) else {
            return Some(default);
        };
        let text = value.as_str().unwrap_or_default();
        let Some(number) = parse_int(text) else {
            self.push(
                "int_parsing",
                name,
                "Input should be a valid integer, unable to parse string as an integer",
                value.clone(),
                None,
            );
            return None;
        };
        if number < ge {
            self.push(
                "greater_than_equal",
                name,
                &format!("Input should be greater than or equal to {ge}"),
                value.clone(),
                Some(json!({ "ge": ge })),
            );
            return None;
        }
        if let Some(le) = le.filter(|le| number > *le) {
            self.push(
                "less_than_equal",
                name,
                &format!("Input should be less than or equal to {le}"),
                value.clone(),
                Some(json!({ "le": le })),
            );
            return None;
        }
        Some(number)
    }

    /// A required `Literal[...]` or `StrEnum` field.
    pub fn required_choice(
        &mut self,
        name: &str,
        choices: &[&str],
        kind: Choice,
    ) -> Option<String> {
        let value = self.present(name, true)?;
        self.choice(name, value, choices, kind)
    }

    /// An optional `Literal[...] | None` or `StrEnum | None`, one of `choices`.
    pub fn optional_choice(
        &mut self,
        name: &str,
        choices: &[&str],
        kind: Choice,
    ) -> Option<Option<String>> {
        match self.present(name, false) {
            None | Some(Value::Null) => Some(None),
            Some(value) => self.choice(name, value, choices, kind).map(Some),
        }
    }

    /// A field validator's `ValueError`, raised for a value that passed the field's own constraints.
    pub fn value_error(&mut self, name: &str, message: &str, input: Value) {
        self.push(
            "value_error",
            name,
            &format!("Value error, {message}"),
            input,
            Some(json!({ "error": {} })),
        );
    }

    /// Any JSON object, as `dict[str, Any]`.
    pub fn object(&mut self, name: &str) -> Option<Map<String, Value>> {
        let value = self.present(name, true)?;
        match value.as_object() {
            Some(map) => Some(map.clone()),
            None => {
                self.push(
                    "dict_type",
                    name,
                    "Input should be a valid dictionary",
                    value.clone(),
                    None,
                );
                None
            }
        }
    }

    /// A `bool` with a default, read as Pydantic's lax mode reads one from JSON or from query text.
    pub fn boolean(&mut self, name: &str, default: bool) -> Option<bool> {
        let Some(value) = self.present(name, false) else {
            return Some(default);
        };
        let parsing = "Input should be a valid boolean, unable to interpret input";
        let outcome = match value {
            Value::Bool(b) => Ok(*b),
            Value::String(text) => str_as_bool(text).ok_or(("bool_parsing", parsing)),
            Value::Number(number) => match (number.as_i64(), number.as_f64()) {
                (Some(0), _) => Ok(false),
                (Some(1), _) => Ok(true),
                (Some(_), _) => Err(("bool_parsing", parsing)),
                (None, Some(0.0)) => Ok(false),
                (None, Some(1.0)) => Ok(true),
                _ => Err(("bool_type", "Input should be a valid boolean")),
            },
            _ => Err(("bool_type", "Input should be a valid boolean")),
        };
        match outcome {
            Ok(b) => Some(b),
            Err((kind, msg)) => {
                self.push(kind, name, msg, value.clone(), None);
                None
            }
        }
    }

    /// An `int` with a default and `ge`/`le` bounds, from a JSON number, a whole float or text.
    pub fn integer(&mut self, name: &str, default: i64, ge: i64, le: i64) -> Option<i64> {
        let Some(value) = self.present(name, false) else {
            return Some(default);
        };
        // Beyond 64 bits only the bounds can be at fault; the sign says which.
        let number: Result<i128, (&str, &str)> = match value {
            Value::Bool(b) => Ok(i128::from(*b)),
            Value::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
                (Some(i), _, _) => Ok(i128::from(i)),
                (None, Some(u), _) => Ok(i128::from(u)),
                (None, None, Some(f)) if f.fract() == 0.0 => {
                    Ok(f.clamp(i128::MIN as f64, i128::MAX as f64) as i128)
                }
                _ => Err((
                    "int_from_float",
                    "Input should be a valid integer, got a number with a fractional part",
                )),
            },
            Value::String(text) => parse_int(text).map(i128::from).ok_or((
                "int_parsing",
                "Input should be a valid integer, unable to parse string as an integer",
            )),
            _ => Err(("int_type", "Input should be a valid integer")),
        };
        let number = match number {
            Ok(number) => number,
            Err((kind, msg)) => {
                self.push(kind, name, msg, value.clone(), None);
                return None;
            }
        };
        if number < i128::from(ge) {
            self.push(
                "greater_than_equal",
                name,
                &format!("Input should be greater than or equal to {ge}"),
                value.clone(),
                Some(json!({ "ge": ge })),
            );
            return None;
        }
        if number > i128::from(le) {
            self.push(
                "less_than_equal",
                name,
                &format!("Input should be less than or equal to {le}"),
                value.clone(),
                Some(json!({ "le": le })),
            );
            return None;
        }
        Some(number as i64)
    }

    /// An `int | None` with `ge`/`le` bounds: absent or `null` gives `None`.
    pub fn optional_integer(&mut self, name: &str, ge: i64, le: i64) -> Option<Option<i64>> {
        match self.present(name, false) {
            None | Some(Value::Null) => Some(None),
            Some(_) => self.integer(name, 0, ge, le).map(Some),
        }
    }

    /// A `str` with a default and length bounds: absent gives the default, `null` is refused.
    pub fn defaulted_string(
        &mut self,
        name: &str,
        default: &str,
        min: usize,
        max: usize,
    ) -> Option<String> {
        let Some(value) = self.present(name, false) else {
            return Some(default.to_string());
        };
        let text = self.text(name, value)?;
        self.bounded(name, text, min, max, false)
            .then(|| text.to_string())
    }

    /// A `SecretStr | None` with length bounds applied to a given string.
    pub fn optional_secret(
        &mut self,
        name: &str,
        min: usize,
        max: usize,
    ) -> Option<Option<String>> {
        match self.present(name, false) {
            None | Some(Value::Null) => Some(None),
            Some(value) => {
                let text = self.text(name, value)?;
                self.bounded(name, text, min, max, true)
                    .then(|| Some(text.to_string()))
            }
        }
    }

    /// An optional nested model (`Model | None`): `Some(None)` when absent or null, `None` when it is not an object,
    /// otherwise a model reading its fields, whose errors `absorb` adds to this one.
    pub fn optional_nested(&mut self, name: &str, class_name: &str) -> Option<Option<Model<'a>>> {
        match self.present(name, false) {
            None | Some(Value::Null) => Some(None),
            Some(value) if value.is_object() => {
                let mut location = self.location.clone();
                location.push(json!(name));
                Some(Some(Self::located(location, value)))
            }
            Some(value) => {
                self.push(
                    "model_type",
                    name,
                    &format!("Input should be a valid dictionary or instance of {class_name}"),
                    value.clone(),
                    Some(json!({ "class_name": class_name })),
                );
                None
            }
        }
    }

    /// An optional `list[Model]` with at most `max` entries, empty when absent. An entry that is not an object is
    /// reported here; each other one is returned for its own fields, its errors to be absorbed.
    pub fn nested_list(
        &mut self,
        name: &str,
        max: usize,
        class_name: &str,
    ) -> Option<Vec<Model<'a>>> {
        let Some(value) = self.present(name, false) else {
            return self.fields.map(|_| Vec::new());
        };
        let Some(items) = value.as_array() else {
            self.push(
                "list_type",
                name,
                "Input should be a valid list",
                value.clone(),
                None,
            );
            return None;
        };
        if items.len() > max {
            self.push(
                "too_long",
                name,
                &format!(
                    "List should have at most {max} items after validation, not {}",
                    items.len()
                ),
                value.clone(),
                Some(json!({ "field_type": "List", "max_length": max, "actual_length": items.len() })),
            );
            return None;
        }
        let mut models = Vec::with_capacity(items.len());
        for (position, item) in items.iter().enumerate() {
            let mut location = self.location.clone();
            location.extend([json!(name), json!(position)]);
            if item.is_object() {
                models.push(Self::located(location, item));
            } else {
                self.errors.push(error(
                    "model_type",
                    Value::Array(location),
                    &format!("Input should be a valid dictionary or instance of {class_name}"),
                    item.clone(),
                    Some(json!({ "class_name": class_name })),
                ));
            }
        }
        Some(models)
    }

    /// Take a nested model's errors as this model's own.
    pub fn absorb(&mut self, nested: Model<'a>) {
        self.errors.extend(nested.errors);
    }

    /// Whether every field so far validated, which is when Pydantic runs a model validator.
    pub fn fields_valid(&self) -> bool {
        self.errors.is_empty()
    }

    /// A model validator's `ValueError`: located at the model itself, with the whole input.
    pub fn model_error(&mut self, message: &str) {
        let input = self.input.clone();
        self.errors.push(error(
            "value_error",
            Value::Array(self.location.clone()),
            &format!("Value error, {message}"),
            input,
            Some(json!({ "error": {} })),
        ));
    }

    /// A required `PydanticObjectId` field. FastAPI validates a JSON body in Python mode, where the field calls
    /// `ObjectId(value)`: `null` is a fresh identifier, as `ObjectId(None)` is, and any other value that is not 24
    /// hexadecimal digits is a value error.
    pub fn object_id(&mut self, name: &str) -> Option<bson::oid::ObjectId> {
        let value = self.present(name, true)?;
        match value {
            Value::Null => Some(bson::oid::ObjectId::new()),
            Value::String(text) if bson::oid::ObjectId::parse_str(text).is_ok() => {
                bson::oid::ObjectId::parse_str(text).ok()
            }
            other => {
                let input = other.clone();
                self.push(
                    "value_error",
                    name,
                    "Value error, Id must be of type PydanticObjectId",
                    input,
                    Some(json!({ "error": {} })),
                );
                None
            }
        }
    }

    /// An optional `list[PydanticObjectId]` with at most `max` entries, empty when absent.
    pub fn object_ids(&mut self, name: &str, max: usize) -> Option<Vec<bson::oid::ObjectId>> {
        let Some(value) = self.present(name, false) else {
            return self.fields.map(|_| Vec::new());
        };
        let Some(items) = value.as_array() else {
            self.push(
                "list_type",
                name,
                "Input should be a valid list",
                value.clone(),
                None,
            );
            return None;
        };
        if items.len() > max {
            self.push(
                "too_long",
                name,
                &format!(
                    "List should have at most {max} items after validation, not {}",
                    items.len()
                ),
                value.clone(),
                Some(json!({ "field_type": "List", "max_length": max, "actual_length": items.len() })),
            );
            return None;
        }
        let mut ids = Vec::with_capacity(items.len());
        for (position, item) in items.iter().enumerate() {
            let mut loc = self.location.clone();
            loc.extend([json!(name), json!(position)]);
            let loc = Value::Array(loc);
            match item.as_str().map(bson::oid::ObjectId::parse_str) {
                Some(Ok(id)) => ids.push(id),
                Some(Err(_)) => {
                    self.errors.push(error(
                        "value_error",
                        loc,
                        "Value error, Id must be of type PydanticObjectId",
                        item.clone(),
                        Some(json!({ "error": {} })),
                    ));
                }
                None => {
                    self.errors.push(error(
                        "string_type",
                        loc,
                        "Input should be a valid string",
                        item.clone(),
                        None,
                    ));
                }
            }
        }
        // An invalid entry has been reported, and the request fails with it.
        Some(ids)
    }

    /// An optional `datetime | None`, read as Pydantic reads one in lax mode. Naive values are taken as UTC, as
    /// `as_utc` takes them; MongoDB keeps milliseconds, so finer precision is dropped as PyMongo drops it.
    pub fn optional_datetime(&mut self, name: &str) -> Option<Option<bson::DateTime>> {
        self.optional_moment(name)
            .map(|moment| moment.map(PyMoment::to_bson))
    }

    /// A required `datetime`, with its offset and microseconds kept for a response that echoes it.
    pub fn moment(&mut self, name: &str) -> Option<PyMoment> {
        self.present(name, true)?;
        self.optional_moment(name)?
    }

    /// An optional `datetime | None`, with its offset and microseconds kept for a response that echoes it.
    pub fn optional_moment(&mut self, name: &str) -> Option<Option<PyMoment>> {
        match self.present(name, false) {
            None | Some(Value::Null) => Some(None),
            Some(value) => {
                let text = self.text(name, value)?;
                match py_moment(text) {
                    Ok(moment) => Some(Some(moment)),
                    Err(error) => {
                        self.push(
                            error.kind,
                            name,
                            &error.message(),
                            json!(text),
                            Some(json!({ "error": error.detail })),
                        );
                        None
                    }
                }
            }
        }
    }

    /// The collected errors, or nothing when the model is valid.
    pub fn finish(self) -> Result<(), ApiError> {
        if self.errors.is_empty() {
            Ok(())
        } else {
            Err(ApiError::Validation(self.errors))
        }
    }
}

/// Why Pydantic refused a `datetime`.
#[derive(Debug, Clone, PartialEq)]
pub struct DatetimeError {
    pub kind: &'static str,
    pub detail: String,
}

impl DatetimeError {
    pub fn message(&self) -> String {
        let expected = if self.kind == "datetime_parsing" {
            "datetime"
        } else {
            "datetime or date"
        };
        format!("Input should be a valid {expected}, {}", self.detail)
    }
}

/// A `datetime` as Pydantic read it: the instant, in microseconds since the epoch, and the UTC offset it was written
/// with (none for a naive value, which `as_utc` takes as UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PyMoment {
    pub utc_micros: i64,
    pub offset_seconds: Option<i32>,
}

impl PyMoment {
    /// The instant as MongoDB stores it: PyMongo keeps milliseconds, truncating toward the past.
    pub fn to_bson(self) -> bson::DateTime {
        bson::DateTime::from_millis(self.utc_micros.div_euclid(1000))
    }

    fn local_micros(self) -> i64 {
        self.utc_micros + i64::from(self.offset_seconds.unwrap_or(0)) * 1_000_000
    }

    /// Pydantic's JSON form of the aware value: local time in its own offset, microseconds only when there are any,
    /// and `Z` for UTC. `None` outside the years Python's `datetime` holds.
    pub fn iso(self) -> Option<String> {
        let local = chrono::DateTime::from_timestamp_micros(self.local_micros())?.naive_utc();
        if !(1..=9999).contains(&chrono::Datelike::year(&local)) {
            return None;
        }
        let mut text = local.format("%Y-%m-%dT%H:%M:%S").to_string();
        let micros = self.local_micros().rem_euclid(1_000_000);
        if micros != 0 {
            text.push_str(&format!(".{micros:06}"));
        }
        match self.offset_seconds.unwrap_or(0) {
            0 => text.push('Z'),
            offset => {
                let sign = if offset < 0 { '-' } else { '+' };
                let minutes = offset.unsigned_abs() / 60;
                text.push_str(&format!("{sign}{:02}:{:02}", minutes / 60, minutes % 60));
            }
        }
        Some(text)
    }

    /// `moment - timedelta(hours=...)`: the same offset, `None` where Python overflows (before year 1 locally).
    pub fn minus_hours(self, hours: i64) -> Option<PyMoment> {
        let earlier = PyMoment {
            utc_micros: self.utc_micros - hours * 3_600_000_000,
            offset_seconds: self.offset_seconds,
        };
        earlier.iso().map(|_| earlier)
    }
}

/// Pydantic's lax `datetime` from text (pydantic-core, through the same `speedate` parser): an RFC 3339 datetime
/// or a Unix timestamp, else a date at midnight. A parse failure is the date parser's, as pydantic-core reports it;
/// a value Python's `datetime` cannot hold (year 0) is refused after parsing.
pub fn py_moment(text: &str) -> Result<PyMoment, DatetimeError> {
    let config = speedate::DateTimeConfig {
        timestamp_unit: speedate::TimestampUnit::Infer,
        time_config: speedate::TimeConfig {
            microseconds_precision_overflow_behavior:
                speedate::MicrosecondsPrecisionOverflowBehavior::Truncate,
            unix_timestamp_offset: Some(0),
        },
    };
    let bytes = text.as_bytes();
    let (year, moment) = match speedate::DateTime::parse_bytes_with_config(bytes, &config) {
        Ok(moment) => (
            moment.date.year,
            PyMoment {
                utc_micros: moment.timestamp_tz() * 1_000_000 + i64::from(moment.time.microsecond),
                offset_seconds: moment.time.tz_offset,
            },
        ),
        Err(_) => match speedate::Date::parse_bytes(bytes) {
            Ok(date) => (
                date.year,
                PyMoment {
                    utc_micros: date.timestamp() * 1_000_000,
                    offset_seconds: None,
                },
            ),
            Err(error) => {
                return Err(DatetimeError {
                    kind: "datetime_from_date_parsing",
                    detail: strum::EnumMessage::get_documentation(&error)
                        .unwrap_or_default()
                        .to_string(),
                });
            }
        },
    };
    if year == 0 {
        return Err(DatetimeError {
            kind: "datetime_parsing",
            detail: "year 0 is out of range".into(),
        });
    }
    Ok(moment)
}

/// [`py_moment`] as the stored instant.
pub fn py_datetime(text: &str) -> Result<bson::DateTime, DatetimeError> {
    py_moment(text).map(PyMoment::to_bson)
}

/// An integer as Pydantic reads one from text: surrounding whitespace, a sign, digits with single underscores
/// between them, and a fraction only of zeros. Values beyond 64 bits are refused here, where Python takes them.
pub fn parse_int(text: &str) -> Option<i64> {
    let text = text.trim();
    let (negative, rest) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let (whole, fraction) = match rest.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (rest, None),
    };
    if let Some(fraction) = fraction
        && (fraction.is_empty() || !fraction.bytes().all(|b| b == b'0'))
    {
        return None;
    }
    let bytes = whole.as_bytes();
    let well_formed = !bytes.is_empty()
        && bytes.first().is_some_and(u8::is_ascii_digit)
        && bytes.last().is_some_and(u8::is_ascii_digit)
        && bytes.iter().all(|b| b.is_ascii_digit() || *b == b'_')
        && !whole.contains("__");
    if !well_formed {
        return None;
    }
    let digits: String = whole.chars().filter(|c| *c != '_').collect();
    let number: i64 = digits.parse().ok()?;
    Some(if negative { -number } else { number })
}

/// The words Pydantic reads as a boolean, in any case and without surrounding space.
fn str_as_bool(text: &str) -> Option<bool> {
    match text.to_ascii_lowercase().as_str() {
        "0" | "off" | "f" | "false" | "n" | "no" => Some(false),
        "1" | "on" | "t" | "true" | "y" | "yes" => Some(true),
        _ => None,
    }
}

/// How Pydantic names a field restricted to a set of strings.
#[derive(Clone, Copy)]
pub enum Choice {
    /// `Literal["a", "b"]`.
    Literal,
    /// A `StrEnum`.
    Enum,
}

/// Pydantic's list of allowed values: `'a', 'b' or 'c'`.
fn expected(choices: &[&str]) -> String {
    let quoted: Vec<String> = choices.iter().map(|c| format!("'{c}'")).collect();
    match quoted.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// A `PydanticObjectId` path parameter, or its validation error.
pub fn object_id(name: &str, text: &str) -> Result<bson::oid::ObjectId, Value> {
    bson::oid::ObjectId::parse_str(text).map_err(|_| {
        error(
            "value_error",
            json!(["path", name]),
            "Value error, Id must be of type PydanticObjectId",
            json!(text),
            Some(json!({ "error": {} })),
        )
    })
}

/// The syntax `email_validator` accepts without a deliverability check, and the normalized address Pydantic keeps:
/// the local part as written, the domain in lower case.
pub fn normalize_email(text: &str) -> Result<String, String> {
    let address = text.trim();
    let Some((local, domain)) = address.rsplit_once('@') else {
        return Err("An email address must have an @-sign.".into());
    };
    if local.is_empty() {
        return Err("There must be something before the @-sign.".into());
    }
    if domain.is_empty() {
        return Err("There must be something after the @-sign.".into());
    }
    if local.chars().count() > 64 {
        return Err("The email address is too long before the @-sign.".into());
    }
    const ATEXT: &str = "!#$%&'*+-/=?^_`{|}~";
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err("The email address contains a period in an invalid position.".into());
    }
    if let Some(bad) = local
        .chars()
        .find(|c| !(c.is_alphanumeric() || *c == '.' || ATEXT.contains(*c)))
    {
        return Err(format!(
            "The email address contains invalid characters before the @-sign: '{bad}'."
        ));
    }
    let domain = domain.to_lowercase();
    if domain.len() > 253 {
        return Err("The email address is too long after the @-sign.".into());
    }
    if !domain.contains('.') {
        return Err("The part after the @-sign is not valid. It should have a period.".into());
    }
    for label in domain.split('.') {
        if label.is_empty() {
            return Err("An email address cannot have two periods in a row.".into());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(
                "An email address cannot have a hyphen immediately before or after a period."
                    .into(),
            );
        }
        if label.chars().count() > 63 {
            return Err(
                "After the @-sign, periods cannot be separated by so many characters.".into(),
            );
        }
        if let Some(bad) = label.chars().find(|c| !(c.is_alphanumeric() || *c == '-')) {
            return Err(format!(
                "The part after the @-sign contains invalid characters: '{bad}'."
            ));
        }
    }
    let tld = domain.rsplit('.').next().unwrap_or("");
    if tld.chars().all(|c| c.is_ascii_digit()) {
        return Err("The part after the @-sign is not valid IDNA.".into());
    }
    const SPECIAL: &[&str] = &["arpa", "invalid", "local", "localhost", "onion", "test"];
    if SPECIAL
        .iter()
        .any(|s| domain == *s || domain.ends_with(&format!(".{s}")))
    {
        return Err(
            "The part after the @-sign is a special-use or reserved name that cannot be used with email."
                .into(),
        );
    }
    Ok(format!("{local}@{domain}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_parse_from_text_as_pydantic_parses_them() {
        for (text, want) in [
            ("1", Some(1)),
            (" 2 ", Some(2)),
            ("+3", Some(3)),
            ("-0", Some(0)),
            ("1.0", Some(1)),
            ("1.00", Some(1)),
            ("-1.0", Some(-1)),
            ("1_000", Some(1000)),
            ("1_0.0", Some(10)),
            ("00012", Some(12)),
            ("\t7\n", Some(7)),
            ("1.5", None),
            ("1.", None),
            (".0", None),
            ("1e3", None),
            ("", None),
            ("0x10", None),
            ("1__0", None),
            ("_1", None),
            ("1_", None),
            ("1.0_0", None),
        ] {
            assert_eq!(parse_int(text), want, "{text:?}");
        }
    }

    #[test]
    fn email_addresses_normalize_as_pydantic_does() {
        assert_eq!(
            normalize_email("Root@Example.NET").unwrap(),
            "Root@example.net"
        );
        for bad in [
            "not-an-address",
            "a@b",
            "@example.net",
            "a@",
            "a..b@example.net",
            "a@-x.net",
            "a@x.test",
            "a b@example.net",
            "a@1.2.3.4",
        ] {
            assert!(normalize_email(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn errors_come_in_field_order_and_all_at_once() {
        let body = Body::Json(json!({ "email": "nope", "display_name": "", "password": "short" }));
        let mut model = Model::body(&body);
        model.email("email");
        model.string("display_name", 1, 120);
        model.secret("password", 12, 1024);
        model.secret("bootstrap_token", 0, usize::MAX);
        let Err(ApiError::Validation(errors)) = model.finish() else {
            panic!("expected errors")
        };
        let kinds: Vec<_> = errors
            .iter()
            .map(|e| (e["type"].as_str().unwrap(), e["loc"][1].as_str().unwrap()))
            .collect();
        assert_eq!(
            kinds,
            [
                ("value_error", "email"),
                ("string_too_short", "display_name"),
                ("too_short", "password"),
                ("missing", "bootstrap_token")
            ]
        );
    }
}
