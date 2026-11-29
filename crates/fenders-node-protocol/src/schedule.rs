//! Bounded five-field cron evaluation. UTC occurrence identities are derived from
//! local wall time; repeated DST minutes select only their earlier instant.
use crate::error::{Error, Result};
use jiff::{
    SignedDuration, Timestamp,
    fmt::temporal::DateTimePrinter,
    tz::{AmbiguousOffset, Offset, TimeZone, TimeZoneDatabase},
};
use std::sync::OnceLock;

/// Version of the bundled IANA Time Zone Database compiled into this binary.
pub use jiff_tzdb::VERSION as IANA_TZDB_VERSION;

const RFC3339_PRINTER: DateTimePrinter = DateTimePrinter::new();
static BUNDLED_TZDB: OnceLock<TimeZoneDatabase> = OnceLock::new();

fn bundled_tzdb() -> &'static TimeZoneDatabase {
    BUNDLED_TZDB.get_or_init(TimeZoneDatabase::bundled)
}

/// Parses a strict RFC 3339 timestamp (`YYYY-MM-DD[Tt ]HH:MM:SS(.frac)?(Z|z|±HH:MM)`).
pub fn parse_rfc3339(value: &str) -> Result<Timestamp> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(Error::invalid("invalid RFC 3339 timestamp"));
    }
    let mut i = 19;
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return Err(Error::invalid("invalid RFC 3339 timestamp"));
        }
    }
    match bytes.get(i..) {
        Some([b'Z' | b'z']) => {}
        Some([b'+' | b'-', h1, h2, b':', m1, m2])
            if [h1, h2, m1, m2].iter().all(|b| b.is_ascii_digit()) => {}
        _ => return Err(Error::invalid("invalid RFC 3339 timestamp")),
    }
    value
        .parse::<Timestamp>()
        .map_err(|_| Error::invalid("invalid RFC 3339 timestamp"))
}

/// Formats a UTC instant as RFC 3339 with explicit `+00:00` offset.
pub fn format_rfc3339_utc(time: Timestamp) -> String {
    RFC3339_PRINTER.timestamp_with_offset_to_string(&time, Offset::UTC)
}

/// Formats an instant in the given timezone as RFC 3339 with its numeric UTC
/// offset (no RFC 9557 zone bracket suffix).
pub fn format_rfc3339_in_tz(time: Timestamp, timezone: &TimeZone) -> String {
    RFC3339_PRINTER.timestamp_with_offset_to_string(&time, timezone.to_offset(time))
}

/// Formats a UTC instant truncated to whole seconds with a trailing `Z`.
pub fn format_rfc3339_secs_z(time: Timestamp) -> String {
    let whole = Timestamp::from_second(time.as_second()).unwrap_or(time);
    whole.to_string()
}

#[derive(Debug)]
struct Field {
    values: Vec<u32>,
    wildcard: bool,
}
impl Field {
    fn parse(text: &str, min: u32, max: u32) -> Result<Self> {
        let mut values = Vec::new();
        for item in text.split(',') {
            let mut step_parts = item.split('/');
            let base = step_parts.next().unwrap_or("");
            let step_text = step_parts.next();
            if step_parts.next().is_some() {
                return Err(Error::invalid("invalid cron step"));
            }
            let number = |s: &str| -> Result<u32> {
                if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(Error::invalid(
                        "cron fields require numbers, *, ranges, lists or steps",
                    ));
                }
                s.parse()
                    .map_err(|_| Error::invalid("cron value outside field bounds"))
            };
            let step = step_text.map(number).transpose()?.unwrap_or(1);
            if step == 0 || step > max - min + 1 {
                return Err(Error::invalid("cron step outside field bounds"));
            }
            let (start, end) = if base == "*" {
                (min, max)
            } else if let Some((start, end)) = base.split_once('-') {
                (number(start)?, number(end)?)
            } else {
                let start = number(base)?;
                (start, if step_text.is_some() { max } else { start })
            };
            if start < min || end > max || end < start {
                return Err(Error::invalid("cron value outside field bounds"));
            }
            values.extend((start..=end).step_by(step as usize));
        }
        values.sort_unstable();
        values.dedup();
        Ok(Self {
            values,
            wildcard: text.starts_with('*'),
        })
    }
    fn contains(&self, value: u32) -> bool {
        self.values.binary_search(&value).is_ok()
    }
}

#[derive(Debug)]
pub struct Schedule {
    pub expression: String,
    pub timezone: TimeZone,
    minute: Field,
    hour: Field,
    day: Field,
    month: Field,
    weekday: Field,
}
impl Schedule {
    pub fn parse(expression: &str, timezone: &str) -> Result<Self> {
        if expression.len() > 256 || timezone.len() > 100 {
            return Err(Error::invalid("schedule configuration too long"));
        }
        let fields: Vec<_> = expression.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(Error::invalid(
                "cron requires five fields: minute hour day month weekday",
            ));
        }
        let tz = bundled_tzdb()
            .get(timezone)
            .map_err(|_| Error::invalid("unknown IANA timezone"))?;
        if tz.iana_name() != Some(timezone) {
            return Err(Error::invalid("unknown IANA timezone"));
        }
        let mut weekday = Field::parse(fields[4], 0, 7)?;
        for day in &mut weekday.values {
            if *day == 7 {
                *day = 0;
            }
        }
        weekday.values.sort_unstable();
        weekday.values.dedup();
        Ok(Self {
            expression: fields.join(" "),
            timezone: tz,
            minute: Field::parse(fields[0], 0, 59)?,
            hour: Field::parse(fields[1], 0, 23)?,
            day: Field::parse(fields[2], 1, 31)?,
            month: Field::parse(fields[3], 1, 12)?,
            weekday,
        })
    }

    pub fn timezone_name(&self) -> &str {
        self.timezone.iana_name().unwrap_or("UTC")
    }

    /// Strictly after `after`, at most 100 occurrences, searching at most eight
    /// years between occurrences (including the century leap-year gap).
    /// No wall-clock reads. Impossible expressions stop after eight years.
    pub fn next(&self, after: Timestamp, count: usize) -> Result<Vec<Timestamp>> {
        let after_year = Offset::UTC.to_datetime(after).year();
        if !(1..=9999).contains(&after_year) {
            return Err(Error::invalid(
                "schedule preview year must be between 1 and 9999",
            ));
        }
        if !(1..=100).contains(&count) {
            return Err(Error::invalid(
                "request between 1 and 100 schedule occurrences",
            ));
        }
        let mut date = self.timezone.to_datetime(after).date();
        let mut result = Vec::new();
        let mut days_without_occurrence = 0;
        while days_without_occurrence < 8 * 366 {
            let dom = self.day.contains(date.day() as u32);
            let dow = self
                .weekday
                .contains(date.weekday().to_sunday_zero_offset() as u32);
            let day_matches = if self.day.wildcard || self.weekday.wildcard {
                dom && dow
            } else {
                dom || dow
            };
            if self.month.contains(date.month() as u32) && day_matches {
                for hour in &self.hour.values {
                    for minute in &self.minute.values {
                        let wall = date.at(*hour as i8, *minute as i8, 0, 0);
                        let offset = match self.timezone.to_ambiguous_timestamp(wall).offset() {
                            AmbiguousOffset::Unambiguous { offset } => offset,
                            AmbiguousOffset::Fold { before, .. } => before,
                            AmbiguousOffset::Gap { .. } => continue,
                        };
                        let time = offset
                            .to_timestamp(wall)
                            .map_err(|_| Error::invalid("schedule date outside supported range"))?;
                        if time > after {
                            result.push(time);
                            days_without_occurrence = 0;
                            if result.len() == count {
                                return Ok(result);
                            }
                        }
                    }
                }
            }
            date = date
                .tomorrow()
                .map_err(|_| Error::invalid("schedule date outside supported range"))?;
            days_without_occurrence += 1;
        }
        Err(Error::invalid(
            "not enough schedule occurrences within eight years",
        ))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum OccurrenceDisposition {
    Dispatch,
    Disabled,
    Busy,
    Missed,
    NotDue,
}

/// Eligibility at admission time, not proof of dispatch. The caller must hold
/// the app/trigger transaction lock and record the result with its occurrence ID.
pub fn disposition(
    due: Timestamp,
    now: Timestamp,
    enabled: bool,
    command_active: bool,
) -> OccurrenceDisposition {
    if !enabled {
        OccurrenceDisposition::Disabled
    } else if due > now {
        OccurrenceDisposition::NotDue
    } else if now.duration_since(due) > SignedDuration::from_secs(60) {
        OccurrenceDisposition::Missed
    } else if command_active {
        OccurrenceDisposition::Busy
    } else {
        OccurrenceDisposition::Dispatch
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn utc(value: &str) -> Timestamp {
        parse_rfc3339(value).unwrap()
    }
    #[test]
    fn numeric_syntax_and_validation() {
        assert!(
            Schedule::parse("* * * * *", "UTC")
                .unwrap()
                .next(Timestamp::MAX, 1)
                .is_err()
        );
        assert!(
            Schedule::parse("* * * * *", "UTC")
                .unwrap()
                .next(Timestamp::MIN, 1)
                .is_err()
        );
        let schedule = Schedule::parse("  5/20  8-10 * * 1,3,5 ", "UTC").unwrap();
        assert_eq!(schedule.expression, "5/20 8-10 * * 1,3,5");
        assert_eq!(schedule.timezone_name(), "UTC");
        assert_eq!(
            schedule.next(utc("2026-10-05T08:05:00Z"), 3).unwrap(),
            vec![
                utc("2026-10-05T08:25:00Z"),
                utc("2026-10-05T08:45:00Z"),
                utc("2026-10-05T09:05:00Z")
            ]
        );
        for invalid in [
            "* * * *",
            "* * * * * *",
            "60 * * * *",
            "0 24 * * *",
            "0 0 0 * *",
            "0 0 * 13 *",
            "0 0 * * 8",
            "*/0 * * * *",
            "*/61 * * * *",
            "1-0 * * * *",
            "1,,2 * * * *",
            "1/2/3 * * * *",
            "@daily",
            "0 0 * * MON",
            "+1 * * * *",
        ] {
            assert!(
                Schedule::parse(invalid, "UTC").is_err(),
                "accepted {invalid}"
            );
        }
        assert!(Schedule::parse("* * * * *", "Invalid/Zone").is_err());
        assert!(Schedule::parse("* * * * *", "america/new_york").is_err());
        assert!(
            Schedule::parse("0 0 30 2 *", "UTC")
                .unwrap()
                .next(utc("2026-01-01T00:00:00Z"), 1)
                .is_err()
        );
    }
    #[test]
    fn rfc3339_parsing_and_formatting_preserve_wire_contract() {
        let ny = Schedule::parse("30 1 * * *", "America/New_York").unwrap();
        let ts = parse_rfc3339("2026-11-01T05:30:00Z").unwrap();
        assert_eq!(format_rfc3339_utc(ts), "2026-11-01T05:30:00+00:00");
        assert_eq!(
            format_rfc3339_in_tz(ts, &ny.timezone),
            "2026-11-01T01:30:00-04:00"
        );
        assert_eq!(format_rfc3339_secs_z(ts), "2026-11-01T05:30:00Z");
        let frac = parse_rfc3339("2026-11-01T05:30:00.123456+00:00").unwrap();
        assert_eq!(format_rfc3339_secs_z(frac), "2026-11-01T05:30:00Z");
        assert!(parse_rfc3339("2026-11-01 05:30:00+00:00").is_ok());
        for bad in [
            "2026-11-01",
            "2026-11-01T05:30:00",
            "2026-11-01T05:30Z",
            "2026-11-01T05:30:00+00",
            "2026-11-01T05:30:00Z[UTC]",
            "2026-11-01T05:30:00.Z",
        ] {
            assert!(parse_rfc3339(bad).is_err(), "accepted {bad}");
        }
    }
    #[test]
    fn dst_gaps_skip_and_folds_use_only_earlier_instant() {
        let spring = Schedule::parse("30 2 * * *", "America/New_York").unwrap();
        assert_eq!(
            spring.next(utc("2026-03-07T08:00:00Z"), 1).unwrap(),
            vec![utc("2026-03-09T06:30:00Z")]
        );
        let fall = Schedule::parse("30 1 * * *", "America/New_York").unwrap();
        assert_eq!(
            fall.next(utc("2026-11-01T00:00:00Z"), 2).unwrap(),
            vec![utc("2026-11-01T05:30:00Z"), utc("2026-11-02T06:30:00Z")]
        );
        assert_eq!(
            fall.next(utc("2026-11-01T05:30:01Z"), 1).unwrap(),
            vec![utc("2026-11-02T06:30:00Z")]
        );
        let zagreb = Schedule::parse("30 2 * * *", "Europe/Zagreb").unwrap();
        assert_eq!(
            zagreb.next(utc("2026-10-25T00:00:00Z"), 2).unwrap(),
            vec![utc("2026-10-25T00:30:00Z"), utc("2026-10-26T01:30:00Z")]
        );
    }
    #[test]
    fn calendar_and_day_union() {
        let union = Schedule::parse("0 9 1 * 1", "UTC").unwrap();
        assert_eq!(
            union.next(utc("2026-10-30T00:00:00Z"), 2).unwrap(),
            vec![utc("2026-11-01T09:00:00Z"), utc("2026-11-02T09:00:00Z")]
        );
        let leap = Schedule::parse("0 0 29 2 *", "UTC").unwrap();
        assert_eq!(
            leap.next(utc("2096-03-01T00:00:00Z"), 1).unwrap(),
            vec![utc("2104-02-29T00:00:00Z")]
        );
        assert_eq!(leap.next(utc("2096-03-01T00:00:00Z"), 5).unwrap().len(), 5);
        assert_eq!(
            Schedule::parse("0 0 * * 0", "UTC")
                .unwrap()
                .next(utc("2026-10-06T00:00:00Z"), 5)
                .unwrap(),
            Schedule::parse("0 0 * * 7", "UTC")
                .unwrap()
                .next(utc("2026-10-06T00:00:00Z"), 5)
                .unwrap()
        );
        let step = Schedule::parse("0 0 */2 * 1", "UTC").unwrap();
        assert_eq!(
            step.next(utc("2026-10-06T00:00:00Z"), 1).unwrap(),
            vec![utc("2026-10-19T00:00:00Z")]
        );
    }
    #[test]
    fn admission_deadline_and_priority() {
        let due = utc("2026-10-06T09:00:00Z");
        assert_eq!(
            disposition(due, due, true, false),
            OccurrenceDisposition::Dispatch
        );
        assert_eq!(
            disposition(due, due + SignedDuration::from_secs(60), true, false),
            OccurrenceDisposition::Dispatch
        );
        assert_eq!(
            disposition(due, due + SignedDuration::from_secs(61), true, false),
            OccurrenceDisposition::Missed
        );
        assert_eq!(
            disposition(due, due, true, true),
            OccurrenceDisposition::Busy
        );
        assert_eq!(
            disposition(due, due, false, true),
            OccurrenceDisposition::Disabled
        );
        assert_eq!(
            disposition(due, due - SignedDuration::from_secs(1), true, false),
            OccurrenceDisposition::NotDue
        );
    }
}
