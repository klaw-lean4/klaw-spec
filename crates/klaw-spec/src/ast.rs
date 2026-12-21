use crate::snapshot::CorpusKind;
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Strictly validated Gregorian calendar date (`YYYY-MM-DD`, year `1..=9999`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CalendarDate {
    year: u16,
    month: u8,
    day: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarDateError(pub String);

impl fmt::Display for CalendarDateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CalendarDateError {}

impl CalendarDate {
    pub fn new(year: u16, month: u8, day: u8) -> Result<Self, CalendarDateError> {
        if !(1..=9999).contains(&year) {
            return Err(CalendarDateError(format!("year out of range 1..=9999: {year}")));
        }
        if !(1..=12).contains(&month) {
            return Err(CalendarDateError(format!("month out of range 1..=12: {month}")));
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            return Err(CalendarDateError(format!(
                "day {day} out of range 1..={max_day} for {year:04}-{month:02}"
            )));
        }
        Ok(Self { year, month, day })
    }

    pub fn parse(s: &str) -> Result<Self, CalendarDateError> {
        let bytes = s.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return Err(CalendarDateError(format!("expected YYYY-MM-DD, got {s:?}")));
        }
        let year: u16 = s[0..4]
            .parse()
            .map_err(|_| CalendarDateError(format!("invalid year in {s:?}")))?;
        let month: u8 = s[5..7]
            .parse()
            .map_err(|_| CalendarDateError(format!("invalid month in {s:?}")))?;
        let day: u8 = s[8..10]
            .parse()
            .map_err(|_| CalendarDateError(format!("invalid day in {s:?}")))?;
        Self::new(year, month, day)
    }

    pub fn year(self) -> u16 {
        self.year
    }
    pub fn month(self) -> u8 {
        self.month
    }
    pub fn day(self) -> u8 {
        self.day
    }
}

fn is_leap_year(year: u16) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

impl fmt::Display for CalendarDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl Serialize for CalendarDate {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for CalendarDate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        CalendarDate::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for CalendarDate {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "CalendarDate".into()
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        concat!(module_path!(), "::CalendarDate").into()
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        // Serialized as a `YYYY-MM-DD` string (see `Serialize`/`Deserialize`
        // above); the schema must keep stating exactly that (INV-01, INV-06).
        schemars::json_schema!({
            "type": "string",
            "format": "date",
            "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
        })
    }
}

/// Unique document identifier across corpora and effective dates.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DocUid {
    pub corpus: CorpusKind,
    pub raw_id: String,
    pub mst: String,
    pub eff_date: CalendarDate,
}

pub type ArtCode = String;
pub type ParaNo = Option<u32>;
pub type ItemCode = Option<String>;
pub type SubCode = Option<String>;

/// Canonical coordinate of a statutory unit `(DocUid, ArtCode, ParaNo, ItemCode, SubCode)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct UnitCoord(pub DocUid, pub ArtCode, pub ParaNo, pub ItemCode, pub SubCode);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    Live,
    Deleted,
    Future,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DocRole {
    PrimaryNorm,
    CaseRuling,
    AuxComparison,
    HistoricalEdition,
    EnglishTranslation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValidWindow {
    pub from: CalendarDate,
    pub to: Option<CalendarDate>,
}

/// Normative scope envelope attached to every AST unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScopeEnvelope {
    pub lifecycle: Lifecycle,
    pub doc_role: DocRole,
    pub hierarchy_level: u8,
    pub norm_semantic_enabled: bool,
    pub is_context_skeleton: bool,
    pub valid_window: ValidWindow,
}

impl ScopeEnvelope {
    pub fn validate(&self) -> Result<(), String> {
        if self.hierarchy_level > 9 {
            return Err(format!(
                "hierarchy_level must be in 0..=9, got {}",
                self.hierarchy_level
            ));
        }
        if let Some(to) = self.valid_window.to {
            if to < self.valid_window.from {
                return Err(format!(
                    "valid_window.to ({to}) precedes valid_window.from ({})",
                    self.valid_window.from
                ));
            }
        }
        Ok(())
    }
}

/// Canonical AST unit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AstUnit {
    pub coord: UnitCoord,
    pub heading: Option<String>,
    pub text: String,
    pub envelope: ScopeEnvelope,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar_date_leap_year_validation() {
        assert!(CalendarDate::parse("2024-02-29").is_ok());
        assert!(CalendarDate::parse("2000-02-29").is_ok());
        assert!(CalendarDate::parse("2023-02-29").is_err());
        assert!(CalendarDate::parse("1900-02-29").is_err());
        assert!(CalendarDate::parse("0000-01-01").is_err());
        assert!(CalendarDate::parse("2026-04-31").is_err());
        assert!(CalendarDate::parse("9999-12-31").is_ok());
    }

    #[test]
    fn scope_envelope_hierarchy_bounds() {
        let env = ScopeEnvelope {
            lifecycle: Lifecycle::Live,
            doc_role: DocRole::PrimaryNorm,
            hierarchy_level: 10,
            norm_semantic_enabled: true,
            is_context_skeleton: false,
            valid_window: ValidWindow {
                from: CalendarDate::new(2026, 1, 1).unwrap(),
                to: None,
            },
        };
        assert!(env.validate().is_err());
    }
}
