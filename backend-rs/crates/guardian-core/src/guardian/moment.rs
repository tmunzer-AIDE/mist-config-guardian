//! An aware UTC datetime at Python's microsecond precision, written as Pydantic writes one.

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// A UTC instant with microsecond precision. Pydantic writes it as `2026-12-01T00:00:00Z`, with six fractional
/// digits only when there are microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Moment(DateTime<Utc>);

impl Moment {
    /// Microseconds since the epoch.
    pub fn from_micros(micros: i64) -> Self {
        Self(DateTime::from_timestamp_micros(micros).unwrap_or(DateTime::<Utc>::MIN_UTC))
    }

    pub fn from_millis(millis: i64) -> Self {
        Self::from_micros(millis.saturating_mul(1000))
    }

    pub fn micros(self) -> i64 {
        self.0.timestamp_micros()
    }

    pub fn millis(self) -> i64 {
        self.0.timestamp_millis()
    }

    /// The current time, truncated to microseconds as Python's clock gives it.
    pub fn now() -> Self {
        Self::from_micros(Utc::now().timestamp_micros())
    }

    pub fn plus(self, delta: TimeDelta) -> Self {
        Self::from_micros(
            self.micros()
                .saturating_add(delta.num_microseconds().unwrap_or(i64::MAX)),
        )
    }

    /// Pydantic's JSON form.
    pub fn iso(self) -> String {
        if self.0.timestamp_subsec_micros() == 0 {
            self.0.format("%Y-%m-%dT%H:%M:%SZ").to_string()
        } else {
            self.0.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
        }
    }

    /// An RFC 3339 instant with an offset (`Z` or `±hh:mm`), at most microsecond precision kept.
    pub fn parse(text: &str) -> Option<Self> {
        let parsed = DateTime::parse_from_rfc3339(text).ok()?;
        Some(Self::from_micros(
            parsed.with_timezone(&Utc).timestamp_micros(),
        ))
    }
}

impl fmt::Display for Moment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.iso())
    }
}

impl Serialize for Moment {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.iso())
    }
}

impl<'de> Deserialize<'de> for Moment {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text)
            .ok_or_else(|| serde::de::Error::custom(format!("{text:?} is not an aware datetime")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_as_pydantic_writes_it() {
        assert_eq!(
            Moment::from_millis(1_764_547_200_000).iso(),
            "2025-12-01T00:00:00Z"
        );
        assert_eq!(
            Moment::from_micros(1_764_547_200_000_123).iso(),
            "2025-12-01T00:00:00.000123Z"
        );
        let parsed = Moment::parse("2025-12-01T01:00:00.5+01:00").unwrap();
        assert_eq!(parsed.iso(), "2025-12-01T00:00:00.500000Z");
    }
}
