// SPDX-License-Identifier: AGPL-3.0-only

//! Zero-dependency 5-field cron expression parser, fixed-offset timezone validator, and
//! deterministic schedule evaluator (`forbid`/`allow`/`cancel_previous` overlap and
//! `coalesce`/`skip` misfire policies).

use kat0_pipeline_protocol::limits::{MAX_CRON_EXPR_BYTES, MAX_ID_BYTES};
use serde::{Deserialize, Serialize};

use crate::EngineError;

const SECONDS_PER_MINUTE: i64 = 60;
const SECONDS_PER_HOUR: i64 = 3_600;
const SECONDS_PER_DAY: i64 = 86_400;
/// Maximum number of calendar days scanned when searching for the next cron match (4 years + leap).
const MAX_SEARCH_DAYS: u32 = 366 * 4 + 2;
/// Maximum number of missed ticks scanned when coalescing misfires (~1 year of hourly or 7 days
/// of per-minute ticks before jumping to the final window).
const MAX_MISFIRE_SCAN_TICKS: usize = 10_080;

/// Policy governing concurrent runs for the same scheduled trigger.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlapPolicy {
    /// Skip the new tick when a prior run from this schedule is still active.
    #[default]
    Forbid,
    /// Allow multiple runs from this schedule to execute concurrently.
    Allow,
    /// Gracefully cancel the active run from this schedule and launch the new tick.
    CancelPrevious,
}

/// Policy governing scheduled ticks that were missed while the daemon was offline.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MisfirePolicy {
    /// Collapse one or more missed ticks into a single catch-up execution.
    #[default]
    Coalesce,
    /// Ignore missed ticks and only fire when the current minute matches the schedule.
    Skip,
}

/// Declarative cron schedule entry under `triggers.schedule` in a workflow file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CronTriggerSpec {
    /// Optional stable ASCII identifier for persistence across restarts.
    #[serde(default)]
    pub id: Option<String>,
    /// Standard 5-field cron expression (`min hour dom month dow`) or macro (`@daily`, etc.).
    pub cron: String,
    /// Timezone specification: `"UTC"`, `"Z"`, or fixed offset `"+HH:MM"` / `"-HH:MM"`.
    #[serde(default = "default_timezone")]
    pub timezone: String,
    /// Concurrency policy when a previous run for this schedule is still active.
    #[serde(default)]
    pub overlap: OverlapPolicy,
    /// Catch-up policy when ticks were missed during downtime.
    #[serde(default)]
    pub misfire: MisfirePolicy,
}

fn default_timezone() -> String {
    "UTC".to_owned()
}

impl CronTriggerSpec {
    /// Validates this schedule specification and returns the parsed [`CronSchedule`] and timezone
    /// offset in seconds east of UTC.
    pub fn validate(&self) -> Result<(CronSchedule, i32), EngineError> {
        if let Some(id) = &self.id {
            validate_trigger_id(id, "schedule")?;
        }
        let schedule = CronSchedule::parse(&self.cron)?;
        let tz_offset = parse_timezone_offset(&self.timezone)?;
        Ok((schedule, tz_offset))
    }

    /// Returns a deterministic persistence key for this schedule within a workflow.
    pub fn stable_key(&self, workflow_key: &str, index: usize) -> String {
        match &self.id {
            Some(id) => format!("{workflow_key}::cron::{id}"),
            None => format!("{workflow_key}::cron::{index}::{}", self.cron.trim()),
        }
    }
}

pub(crate) fn validate_trigger_id(id: &str, kind: &str) -> Result<(), EngineError> {
    if id.is_empty() || id.len() > MAX_ID_BYTES {
        return Err(EngineError::new(format!(
            "Trigger {kind} id must be 1..={MAX_ID_BYTES} bytes"
        )));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(EngineError::new(format!(
            "Trigger {kind} id {id:?} must contain only ASCII letters, digits, '-', '_', or '.'"
        )));
    }
    Ok(())
}

/// Parses a timezone specification (`"UTC"`, `"Z"`, or fixed offset `"+HH:MM"` / `"-HH:MM"` in
/// `-12:00..=+14:00`) into seconds east of UTC.
pub fn parse_timezone_offset(raw: &str) -> Result<i32, EngineError> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("UTC") || trimmed.eq_ignore_ascii_case("Z") {
        return Ok(0);
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() != 6 || (bytes[0] != b'+' && bytes[0] != b'-') || bytes[3] != b':' {
        return Err(EngineError::new(format!(
            "Unsupported timezone {raw:?}; expected \"UTC\", \"Z\", or fixed offset \"+HH:MM\"/\"-HH:MM\""
        )));
    }
    let sign: i32 = if bytes[0] == b'-' { -1 } else { 1 };
    let hours: i32 = trimmed[1..3]
        .parse()
        .map_err(|_| EngineError::new(format!("Invalid timezone hour digits in {raw:?}")))?;
    let minutes: i32 = trimmed[4..6]
        .parse()
        .map_err(|_| EngineError::new(format!("Invalid timezone minute digits in {raw:?}")))?;
    if minutes >= 60 {
        return Err(EngineError::new(format!(
            "Timezone minutes out of range (00..=59) in {raw:?}"
        )));
    }
    let total = sign * (hours * 3_600 + minutes * 60);
    if !(-12 * 3_600..=14 * 3_600).contains(&total) {
        return Err(EngineError::new(format!(
            "Timezone offset {raw:?} outside valid range -12:00..=+14:00"
        )));
    }
    Ok(total)
}

/// Parsed, validated 5-field cron schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CronSchedule {
    minutes: u64,
    hours: u32,
    days_of_month: u32,
    months: u16,
    days_of_week: u8,
    dom_wildcard: bool,
    dow_wildcard: bool,
}

impl CronSchedule {
    /// Parses a standard 5-field cron expression (`minute hour dom month dow`) or predefined macro
    /// (`@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly`, `@annually`).
    pub fn parse(input: &str) -> Result<Self, EngineError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(EngineError::new("Cron expression cannot be empty"));
        }
        if trimmed.len() > MAX_CRON_EXPR_BYTES {
            return Err(EngineError::new(format!(
                "Cron expression exceeds maximum of {MAX_CRON_EXPR_BYTES} bytes"
            )));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(EngineError::new(
                "Cron expression cannot contain control characters",
            ));
        }

        let expanded = match trimmed.to_ascii_lowercase().as_str() {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            "@yearly" | "@annually" => "0 0 1 1 *",
            _ => trimmed,
        };

        let fields: Vec<&str> = expanded.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(EngineError::new(format!(
                "Cron expression {input:?} must have exactly 5 fields (minute hour dom month dow), got {}",
                fields.len()
            )));
        }

        let (minutes, _) = parse_field(fields[0], 0, 59, FieldKind::Numeric)?;
        let (hours, _) = parse_field(fields[1], 0, 23, FieldKind::Numeric)?;
        let (days_of_month, dom_wildcard) = parse_field(fields[2], 1, 31, FieldKind::Numeric)?;
        let (months, _) = parse_field(fields[3], 1, 12, FieldKind::Month)?;
        let (days_of_week, dow_wildcard) = parse_field(fields[4], 0, 7, FieldKind::Weekday)?;

        let schedule = Self {
            minutes,
            hours: u32::try_from(hours).unwrap_or(0),
            days_of_month: u32::try_from(days_of_month).unwrap_or(0),
            months: u16::try_from(months).unwrap_or(0),
            days_of_week: u8::try_from(days_of_week).unwrap_or(0),
            dom_wildcard,
            dow_wildcard,
        };

        // Ensure at least one calendar day is reachable when both DOM and month are restricted.
        if !schedule.has_reachable_calendar_day() {
            return Err(EngineError::new(format!(
                "Cron expression {input:?} matches no valid calendar date"
            )));
        }
        Ok(schedule)
    }

    fn has_reachable_calendar_day(&self) -> bool {
        if self.dom_wildcard || !self.dow_wildcard {
            return true;
        }
        for month in 1u8..=12 {
            if (self.months & (1u16 << month)) == 0 {
                continue;
            }
            // Leap year 2024 gives max valid day per month (29 for Feb).
            let max_day = days_in_month(2024, month);
            for day in 1u8..=max_day {
                if (self.days_of_month & (1u32 << day)) != 0 {
                    return true;
                }
            }
        }
        false
    }

    fn matches_date(&self, year: i32, month: u8, day: u8, dow: u8) -> bool {
        let _ = year;
        if (self.months & (1u16 << month)) == 0 {
            return false;
        }
        let dom_match = (self.days_of_month & (1u32 << day)) != 0;
        let dow_match = (self.days_of_week & (1u8 << dow)) != 0;
        match (self.dom_wildcard, self.dow_wildcard) {
            (true, true) => true,
            (false, true) => dom_match,
            (true, false) => dow_match,
            // Standard Vixie cron union semantics when both DOM and DOW are explicitly restricted.
            (false, false) => dom_match || dow_match,
        }
    }

    /// Returns `true` when the minute containing `unix_secs` (adjusted by `tz_offset_secs`) matches
    /// this cron schedule.
    pub fn matches_unix_secs(&self, unix_secs: u64, tz_offset_secs: i32) -> bool {
        let Some(local) = local_datetime(unix_secs, tz_offset_secs) else {
            return false;
        };
        if !self.matches_date(local.year, local.month, local.day, local.dow) {
            return false;
        }
        let hour_match = (self.hours & (1u32 << local.hour)) != 0;
        let min_match = (self.minutes & (1u64 << local.minute)) != 0;
        hour_match && min_match
    }

    /// Computes the next minute-aligned UNIX timestamp strictly greater than `after_unix_secs`
    /// that satisfies this cron schedule in the given fixed-offset timezone.
    pub fn next_fire_after(&self, after_unix_secs: u64, tz_offset_secs: i32) -> Option<u64> {
        let start_utc = (after_unix_secs / 60).checked_add(1)?.checked_mul(60)?;
        let start_local = local_datetime(start_utc, tz_offset_secs)?;

        let mut days_since_epoch =
            days_from_civil(start_local.year, start_local.month, start_local.day);
        let mut min_hour = start_local.hour;
        let mut min_minute = start_local.minute;

        for _ in 0..MAX_SEARCH_DAYS {
            let (year, month, day) = civil_from_days(days_since_epoch);
            let dow = weekday_from_days(days_since_epoch);

            if (self.months & (1u16 << month)) == 0 {
                // Jump straight to the 1st of the next month.
                let (next_year, next_month) = if month == 12 {
                    (year.checked_add(1)?, 1u8)
                } else {
                    (year, month + 1)
                };
                days_since_epoch = days_from_civil(next_year, next_month, 1);
                min_hour = 0;
                min_minute = 0;
                continue;
            }

            if self.matches_date(year, month, day, dow) {
                for hour in min_hour..24 {
                    if (self.hours & (1u32 << hour)) == 0 {
                        min_minute = 0;
                        continue;
                    }
                    let start_min = if hour == min_hour { min_minute } else { 0 };
                    for minute in start_min..60 {
                        if (self.minutes & (1u64 << minute)) != 0 {
                            let local_secs = days_since_epoch
                                .checked_mul(SECONDS_PER_DAY)?
                                .checked_add(i64::from(hour) * SECONDS_PER_HOUR)?
                                .checked_add(i64::from(minute) * SECONDS_PER_MINUTE)?;
                            let utc_secs = local_secs.checked_sub(i64::from(tz_offset_secs))?;
                            return u64::try_from(utc_secs).ok();
                        }
                    }
                    min_minute = 0;
                }
            }

            days_since_epoch = days_since_epoch.checked_add(1)?;
            min_hour = 0;
            min_minute = 0;
        }
        None
    }

    /// Determines whether this schedule should fire at `now_unix_secs` given an optional persisted
    /// `last_fired_unix_secs` timestamp and `misfire` policy.
    ///
    /// Returns the minute-aligned scheduled UNIX timestamp to record as `last_fired_unix_secs`
    /// when a run is due, or `None` when no run should be triggered.
    pub fn due_fire(
        &self,
        last_fired_unix_secs: Option<u64>,
        now_unix_secs: u64,
        tz_offset_secs: i32,
        misfire: MisfirePolicy,
    ) -> Option<u64> {
        let now_minute = (now_unix_secs / 60) * 60;
        if let Some(last) = last_fired_unix_secs
            && last >= now_minute
        {
            return None;
        }

        match misfire {
            MisfirePolicy::Skip => {
                if self.matches_unix_secs(now_minute, tz_offset_secs) {
                    Some(now_minute)
                } else {
                    None
                }
            }
            MisfirePolicy::Coalesce => {
                let Some(last) = last_fired_unix_secs else {
                    // On first activation without prior state, avoid retroactively firing ancient
                    // timestamps — fire only when the current minute matches.
                    return if self.matches_unix_secs(now_minute, tz_offset_secs) {
                        Some(now_minute)
                    } else {
                        None
                    };
                };

                // Find the latest tick in `(last, now_minute]` so multiple missed ticks coalesce
                // into one execution.
                let mut cursor = last;
                let mut latest_due = None;
                let mut exhausted = true;
                for _ in 0..MAX_MISFIRE_SCAN_TICKS {
                    let Some(next) = self.next_fire_after(cursor, tz_offset_secs) else {
                        exhausted = false;
                        break;
                    };
                    if next > now_minute {
                        exhausted = false;
                        break;
                    }
                    latest_due = Some(next);
                    cursor = next;
                }
                if exhausted && latest_due.is_some() {
                    // Long downtime exceeded the scan budget; coalesce to `now_minute`.
                    return Some(now_minute);
                }
                latest_due
            }
        }
    }
}

#[derive(Clone, Copy)]
enum FieldKind {
    Numeric,
    Month,
    Weekday,
}

fn parse_field(field: &str, min: u8, max: u8, kind: FieldKind) -> Result<(u64, bool), EngineError> {
    if field.is_empty() {
        return Err(EngineError::new("Empty field in cron expression"));
    }
    let is_pure_wildcard = field == "*";
    let mut mask = 0u64;

    for part in field.split(',') {
        if part.is_empty() {
            return Err(EngineError::new(format!(
                "Empty list item in cron field {field:?}"
            )));
        }
        let (range_part, step) = match part.split_once('/') {
            Some((left, step_raw)) => {
                if step_raw.contains('/') {
                    return Err(EngineError::new(format!(
                        "Multiple '/' separators in cron field {part:?}"
                    )));
                }
                let parsed_step: u8 = step_raw.parse().map_err(|_| {
                    EngineError::new(format!("Invalid step {step_raw:?} in cron field {part:?}"))
                })?;
                if parsed_step == 0 || parsed_step > max {
                    return Err(EngineError::new(format!(
                        "Step {parsed_step} out of range 1..={max} in cron field {part:?}"
                    )));
                }
                (left, parsed_step)
            }
            None => (part, 1u8),
        };

        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((lo_raw, hi_raw)) = range_part.split_once('-') {
            let lo = parse_atom(lo_raw, min, max, kind)?;
            let hi = parse_atom(hi_raw, min, max, kind)?;
            if lo > hi {
                return Err(EngineError::new(format!(
                    "Range start {lo} exceeds end {hi} in cron field {part:?}"
                )));
            }
            (lo, hi)
        } else {
            let single = parse_atom(range_part, min, max, kind)?;
            if part.contains('/') {
                (single, max)
            } else {
                (single, single)
            }
        };

        let mut value = start;
        while value <= end {
            let normalized = match kind {
                FieldKind::Weekday if value == 7 => 0,
                _ => value,
            };
            mask |= 1u64 << normalized;
            match value.checked_add(step) {
                Some(next) => value = next,
                None => break,
            }
        }
    }

    if mask == 0 {
        return Err(EngineError::new(format!(
            "Cron field {field:?} matches no values"
        )));
    }
    Ok((mask, is_pure_wildcard))
}

fn parse_atom(raw: &str, min: u8, max: u8, kind: FieldKind) -> Result<u8, EngineError> {
    if raw.is_empty() {
        return Err(EngineError::new("Empty value in cron field"));
    }
    let value = if let Ok(num) = raw.parse::<u8>() {
        num
    } else {
        match kind {
            FieldKind::Month => match raw.to_ascii_uppercase().as_str() {
                "JAN" => 1,
                "FEB" => 2,
                "MAR" => 3,
                "APR" => 4,
                "MAY" => 5,
                "JUN" => 6,
                "JUL" => 7,
                "AUG" => 8,
                "SEP" => 9,
                "OCT" => 10,
                "NOV" => 11,
                "DEC" => 12,
                _ => {
                    return Err(EngineError::new(format!(
                        "Unknown month token {raw:?} in cron expression"
                    )));
                }
            },
            FieldKind::Weekday => match raw.to_ascii_uppercase().as_str() {
                "SUN" => 0,
                "MON" => 1,
                "TUE" => 2,
                "WED" => 3,
                "THU" => 4,
                "FRI" => 5,
                "SAT" => 6,
                _ => {
                    return Err(EngineError::new(format!(
                        "Unknown weekday token {raw:?} in cron expression"
                    )));
                }
            },
            FieldKind::Numeric => {
                return Err(EngineError::new(format!(
                    "Invalid numeric value {raw:?} in cron expression"
                )));
            }
        }
    };
    if value < min || value > max {
        return Err(EngineError::new(format!(
            "Cron value {value} out of allowed range {min}..={max}"
        )));
    }
    Ok(value)
}

#[derive(Clone, Copy, Debug)]
struct LocalDateTime {
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    dow: u8,
}

fn local_datetime(unix_secs: u64, tz_offset_secs: i32) -> Option<LocalDateTime> {
    let adjusted = i64::try_from(unix_secs)
        .ok()?
        .checked_add(i64::from(tz_offset_secs))?;
    let days = adjusted.div_euclid(SECONDS_PER_DAY);
    let secs_of_day = adjusted.rem_euclid(SECONDS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    let hour = u8::try_from(secs_of_day / SECONDS_PER_HOUR).ok()?;
    let minute = u8::try_from((secs_of_day % SECONDS_PER_HOUR) / SECONDS_PER_MINUTE).ok()?;
    let dow = weekday_from_days(days);
    Some(LocalDateTime {
        year,
        month,
        day,
        hour,
        minute,
        dow,
    })
}

/// Converts days since 1970-01-01 to proleptic Gregorian `(year, month 1..=12, day 1..=31)`.
/// Uses Howard Hinnant's civil calendar algorithm.
fn civil_from_days(days_since_epoch: i64) -> (i32, u8, u8) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u8, d as u8)
}

/// Converts proleptic Gregorian `(year, month 1..=12, day 1..=31)` to days since 1970-01-01.
fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Returns weekday (`0 = Sunday ..= 6 = Saturday`). 1970-01-01 was a Thursday (`4`).
fn weekday_from_days(days_since_epoch: i64) -> u8 {
    (days_since_epoch + 4).rem_euclid(7) as u8
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc_secs(year: i32, month: u8, day: u8, hour: u8, minute: u8) -> u64 {
        let days = days_from_civil(year, month, day);
        u64::try_from(
            days * SECONDS_PER_DAY
                + i64::from(hour) * SECONDS_PER_HOUR
                + i64::from(minute) * SECONDS_PER_MINUTE,
        )
        .unwrap()
    }

    #[test]
    fn parses_standard_cron_macros_ranges_steps_and_named_tokens() {
        let daily = CronSchedule::parse("0 3 * * *").unwrap();
        assert!(daily.matches_unix_secs(utc_secs(2026, 11, 29, 3, 0), 0));
        assert!(!daily.matches_unix_secs(utc_secs(2026, 11, 29, 4, 0), 0));
        // Fixed timezone -05:00 -> 08:00 UTC is 03:00 local.
        let tz = parse_timezone_offset("-05:00").unwrap();
        assert!(daily.matches_unix_secs(utc_secs(2026, 11, 29, 8, 0), tz));

        let macro_daily = CronSchedule::parse("@daily").unwrap();
        assert!(macro_daily.matches_unix_secs(utc_secs(2026, 1, 1, 0, 0), 0));

        // Every 15 minutes during business hours Mon-Fri in Jan and Nov.
        let business = CronSchedule::parse("*/15 9-17 * JAN,NOV MON-FRI").unwrap();
        // 2026-11-30 is Monday.
        assert!(business.matches_unix_secs(utc_secs(2026, 11, 30, 9, 30), 0));
        // 2026-11-29 is Sunday.
        assert!(!business.matches_unix_secs(utc_secs(2026, 11, 29, 9, 30), 0));
        // Sunday as 7.
        let sunday = CronSchedule::parse("0 0 * * 7").unwrap();
        assert!(sunday.matches_unix_secs(utc_secs(2026, 11, 29, 0, 0), 0));
    }

    #[test]
    fn computes_next_fire_across_month_and_leap_year_boundaries() {
        let leap = CronSchedule::parse("30 12 29 2 *").unwrap();
        let after = utc_secs(2026, 3, 1, 0, 0);
        let next = leap.next_fire_after(after, 0).unwrap();
        assert_eq!(next, utc_secs(2028, 2, 29, 12, 30));

        let hourly = CronSchedule::parse("15 * * * *").unwrap();
        assert_eq!(
            hourly.next_fire_after(utc_secs(2026, 11, 29, 10, 15), 0),
            Some(utc_secs(2026, 11, 29, 11, 15))
        );
    }

    #[test]
    fn misfire_policies_coalesce_or_skip_missed_ticks_deterministically() {
        let hourly = CronSchedule::parse("0 * * * *").unwrap();
        let last_fired = utc_secs(2026, 11, 29, 1, 0);
        // Daemon wakes up at 04:20 after missing 02:00, 03:00, and 04:00.
        let now = utc_secs(2026, 11, 29, 4, 20);
        assert_eq!(
            hourly.due_fire(Some(last_fired), now, 0, MisfirePolicy::Coalesce),
            Some(utc_secs(2026, 11, 29, 4, 0))
        );
        // Under Skip policy, 04:20 does not match 0 * * * *.
        assert_eq!(
            hourly.due_fire(Some(last_fired), now, 0, MisfirePolicy::Skip),
            None
        );
        // Already fired at 04:00 -> no duplicate at 04:20.
        assert_eq!(
            hourly.due_fire(
                Some(utc_secs(2026, 11, 29, 4, 0)),
                now,
                0,
                MisfirePolicy::Coalesce
            ),
            None
        );
    }

    #[test]
    fn rejects_invalid_cron_expressions_impossible_dates_and_bad_timezones() {
        assert!(CronSchedule::parse("").is_err());
        assert!(CronSchedule::parse("* * * *").is_err());
        assert!(CronSchedule::parse("* * * * * *").is_err());
        assert!(CronSchedule::parse("60 * * * *").is_err());
        assert!(CronSchedule::parse("*/0 * * * *").is_err());
        assert!(CronSchedule::parse("10-5 * * * *").is_err());
        assert!(CronSchedule::parse("0 0 31 2 *").is_err());
        assert!(CronSchedule::parse("0 0 31 4 *").is_err());
        assert!(CronSchedule::parse("0 0 * * *\x00").is_err());

        assert_eq!(parse_timezone_offset("UTC").unwrap(), 0);
        assert_eq!(parse_timezone_offset("Z").unwrap(), 0);
        assert_eq!(parse_timezone_offset("+05:30").unwrap(), 19_800);
        assert!(parse_timezone_offset("America/Lima").is_err());
        assert!(parse_timezone_offset("+15:00").is_err());
        assert!(parse_timezone_offset("-05:60").is_err());
    }
}
