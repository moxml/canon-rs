//! ISO 8601 date and dateTime parsing/formatting for the XSD Date and
//! XSD DateTime codecs.
//!
//! The codecs compress a date or dateTime only when the original string
//! is exactly reproduced by the epoch-seconds representation (an exact
//! `YYYY-MM-DD` date at UTC midnight, or a UTC
//! `YYYY-MM-DDTHH:MM:SSZ` / `YYYY-MM-DDTHH:MM:SS.sssZ` dateTime).
//! Parsing is timezone-independent and rejects offset/pathological
//! inputs as non-compressible; formatting mirrors ECMAScript's
//! `Date.prototype.toISOString` (UTC, 4-digit years in 0000..9999,
//! fractional milliseconds to 3 digits).

const MS_PER_DAY: i64 = 86_400_000;
const MS_PER_HOUR: i64 = 3_600_000;
const MS_PER_MINUTE: i64 = 60_000;
const MS_PER_SECOND: i64 = 1000;

/// Parses an ISO 8601 date (`YYYY-MM-DD`, UTC midnight) or dateTime
/// (`YYYY-MM-DDTHH:MM...` with `Z` or an explicit offset) to
/// milliseconds since the Unix epoch.
pub(crate) fn parse_milliseconds(value: &str) -> Option<i64> {
    if let Some((year, month, day)) = parse_date(value) {
        if !valid_date(year, month, day) {
            return None;
        }
        return Some(days_from_epoch(year, month, day) * MS_PER_DAY);
    }

    let fields = parse_datetime(value)?;
    let (year, month, day) = (fields.year, fields.month, fields.day);
    if !valid_date(year, month, day) {
        return None;
    }
    if fields.hour > 23 || fields.minute > 59 || fields.second > 59 {
        return None;
    }
    let milliseconds = match fields.fraction {
        Some(digits) => {
            let first: String = digits.chars().take(3).collect();
            let padded = if digits.len() > 3 {
                first
            } else {
                let mut text = first;
                while text.len() < 3 {
                    text.push('0');
                }
                text
            };
            padded.parse::<i64>().unwrap_or(0)
        }
        None => 0,
    };
    let offset_seconds = match fields.zone {
        Zone::Utc => 0,
        Zone::Offset(sign, hours, minutes) => {
            if hours > 23 || minutes > 59 {
                return None;
            }
            sign * ((hours * 3600) + (minutes * 60))
        }
    };
    Some(
        (days_from_epoch(year, month, day) * MS_PER_DAY)
            + (fields.hour * MS_PER_SECOND * 3600)
            + (fields.minute * MS_PER_SECOND * 60)
            + (fields.second * MS_PER_SECOND)
            + milliseconds
            - (offset_seconds * 1000),
    )
}

/// Formats milliseconds since the Unix epoch as a UTC ISO 8601 dateTime
/// with 3 fractional digits (ECMAScript `toISOString`).
pub(crate) fn format_iso8601(milliseconds: i64) -> String {
    let days = milliseconds.div_euclid(MS_PER_DAY);
    let remainder = milliseconds.rem_euclid(MS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    let hour = remainder / MS_PER_HOUR;
    let remainder = remainder % MS_PER_HOUR;
    let minute = remainder / MS_PER_MINUTE;
    let remainder = remainder % MS_PER_MINUTE;
    let second = remainder / MS_PER_SECOND;
    let millis = remainder % MS_PER_SECOND;
    format!(
        "{}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        format_year(year),
        month,
        day,
        hour,
        minute,
        second,
        millis
    )
}

/// Formats milliseconds since the Unix epoch as the UTC `YYYY-MM-DD`
/// date (the substring before `T` in the ISO string).
pub(crate) fn format_date(milliseconds: i64) -> String {
    let days = milliseconds.div_euclid(MS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    format!("{}-{:02}-{:02}", format_year(year), month, day)
}

fn format_year(year: i64) -> String {
    if (0..=9999).contains(&year) {
        format!("{year:04}")
    } else if year < 0 {
        format!("-{:06}", -year)
    } else {
        format!("+{:06}", year)
    }
}

fn parse_date(value: &str) -> Option<(i64, i64, i64)> {
    let raw = value.as_bytes();
    if raw.len() != 10 || raw[4] != b'-' || raw[7] != b'-' {
        return None;
    }
    let year = parse_digits(&raw[0..4])?;
    let month = parse_digits(&raw[5..7])?;
    let day = parse_digits(&raw[8..10])?;
    Some((year, month, day))
}

struct DateTimeFields<'a> {
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    fraction: Option<&'a str>,
    zone: Zone,
}

enum Zone {
    Utc,
    Offset(i64, i64, i64),
}

fn parse_datetime(value: &str) -> Option<DateTimeFields<'_>> {
    let raw = value.as_bytes();
    // YYYY-MM-DDTHH:MM is the shortest valid form (16 bytes).
    if raw.len() < 16 || raw[4] != b'-' || raw[7] != b'-' || raw[10] != b'T' || raw[13] != b':' {
        return None;
    }
    let year = parse_digits(&raw[0..4])?;
    let month = parse_digits(&raw[5..7])?;
    let day = parse_digits(&raw[8..10])?;
    let hour = parse_digits(&raw[11..13])?;
    let minute = parse_digits(&raw[14..16])?;
    let mut pos = 16;
    let mut second = 0i64;
    let mut fraction = None;
    if raw.get(pos) == Some(&b':') {
        if raw.len() < pos + 3 {
            return None;
        }
        second = parse_digits(&raw[pos + 1..pos + 3])?;
        pos += 3;
        if raw.get(pos) == Some(&b'.') {
            pos += 1;
            let start = pos;
            while pos < raw.len() && raw[pos].is_ascii_digit() {
                pos += 1;
            }
            if pos == start {
                return None;
            }
            fraction = Some(&value[start..pos]);
        }
    }
    let zone = match raw.get(pos) {
        Some(b'Z') => {
            pos += 1;
            Zone::Utc
        }
        Some(&sign) if sign == b'+' || sign == b'-' => {
            if raw.len() < pos + 6 || raw[pos + 3] != b':' {
                return None;
            }
            let hours = parse_digits(&raw[pos + 1..pos + 3])?;
            let minutes = parse_digits(&raw[pos + 4..pos + 6])?;
            pos += 6;
            let direction = if sign == b'-' { -1 } else { 1 };
            Zone::Offset(direction, hours, minutes)
        }
        _ => return None,
    };
    if pos != raw.len() {
        return None;
    }
    Some(DateTimeFields {
        year,
        month,
        day,
        hour,
        minute,
        second,
        fraction,
        zone,
    })
}

fn parse_digits(bytes: &[u8]) -> Option<i64> {
    let mut value: i64 = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + i64::from(byte - b'0');
    }
    Some(value)
}

fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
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

fn valid_date(year: i64, month: i64, day: i64) -> bool {
    (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month)
}

/// Days from 1970-01-01 to the given proleptic Gregorian date
/// (Howard Hinnant's `days_from_civil`).
fn days_from_epoch(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Proleptic Gregorian date from days since 1970-01-01 (Howard
/// Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    (year, month, day)
}
