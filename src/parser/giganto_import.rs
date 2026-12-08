mod network;
mod sysmon;
#[cfg(test)]
mod tests;

use std::str::FromStr;

use anyhow::{Context, anyhow};
use csv::StringRecord;
use jiff::Timestamp;
use serde::de::DeserializeOwned;
use thiserror::Error;

#[derive(Debug, Error)]
#[error(transparent)]
pub struct GigantoImportError(#[from] anyhow::Error);

pub type GigantoImportResult<T> = std::result::Result<T, GigantoImportError>;

pub trait TryFromGigantoRecord: Sized {
    /// Converts a Giganto CSV record into the implementing type with a timestamp.
    ///
    /// # Errors
    ///
    /// Returns an error if the record cannot be parsed.
    fn try_from_giganto_record(rec: &StringRecord) -> GigantoImportResult<(Self, i64)>;
}

fn parse_giganto_epoch_decimal_timestamp(timestamp: &str) -> GigantoImportResult<Timestamp> {
    if let Some(i) = timestamp.find('.') {
        let secs = timestamp[..i].parse::<i64>().context("invalid timestamp")?;
        let nanos = timestamp[i + 1..]
            .parse::<i32>()
            .context("invalid timestamp")?;
        Timestamp::new(secs, nanos)
            .map_err(|e| anyhow!("failed to create Timestamp: {e}"))
            .map_err(GigantoImportError::from)
    } else {
        Err(anyhow!("invalid timestamp: {timestamp}").into())
    }
}

fn parse_giganto_epoch_decimal_timestamp_ns(timestamp: &str) -> GigantoImportResult<i64> {
    let ts = parse_giganto_epoch_decimal_timestamp(timestamp)?;
    i64::try_from(ts.as_nanosecond())
        .context("to_timestamp_nanos")
        .map_err(GigantoImportError::from)
}

/// Parses an RFC3339 timestamp into nanoseconds since the Unix epoch.
fn parse_giganto_rfc3339_timestamp_ns(s: &str) -> GigantoImportResult<i64> {
    let ts = s
        .parse::<Timestamp>()
        .context("invalid RFC3339 timestamp")?;
    i64::try_from(ts.as_nanosecond())
        .context("to_timestamp_nanos")
        .map_err(GigantoImportError::from)
}

fn parse_comma_separated<T: FromStr>(s: &str) -> std::result::Result<Vec<T>, T::Err> {
    let mut v = Vec::new();
    if s != "-" {
        for t in s.split(',') {
            v.push(t.parse()?);
        }
    }
    Ok(v)
}

/// Parses an optional value, where `-` stands for `None`.
fn parse_optional<T: FromStr>(s: &str) -> std::result::Result<Option<T>, T::Err> {
    if s == "-" {
        Ok(None)
    } else {
        s.parse().map(Some)
    }
}

/// Parses a column holding the JSON of a value in serde's default form,
/// where `-` stands for the value's empty form: an empty list or `None`.
fn parse_json_or_empty<T: DeserializeOwned + Default>(s: &str) -> serde_json::Result<T> {
    if s == "-" {
        Ok(T::default())
    } else {
        serde_json::from_str(s)
    }
}

/// Parses a MAC address written as six `:`-separated two-digit hex octets,
/// where `-` stands for `None`.
fn parse_mac_address(s: &str) -> GigantoImportResult<Option<[u8; 6]>> {
    if s == "-" {
        return Ok(None);
    }
    let mut mac = [0_u8; 6];
    let mut octets = s.split(':');
    for byte in &mut mac {
        let octet = octets
            .next()
            .with_context(|| format!("too few octets in MAC address {s:?}"))?;
        // `from_str_radix` also accepts a leading `+`, which is not a hex
        // digit, so the digits are checked first.
        if octet.len() != 2 || !octet.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(anyhow!("invalid octet {octet:?} in MAC address {s:?}").into());
        }
        *byte = u8::from_str_radix(octet, 16)
            .with_context(|| format!("invalid octet {octet:?} in MAC address {s:?}"))?;
    }
    if octets.next().is_some() {
        return Err(anyhow!("too many octets in MAC address {s:?}").into());
    }
    Ok(Some(mac))
}

/// Returns whether a record carries the `count` columns appended at
/// `first`, after the columns an older export ended with.
///
/// A record that ends at `first` predates them. One that has only some of
/// them is an error, since none of their values can be trusted; columns
/// past them are ignored, like any trailing column the import does not read.
fn has_appended_columns(
    rec: &StringRecord,
    first: usize,
    count: usize,
) -> GigantoImportResult<bool> {
    let len = rec.len();
    if len <= first {
        Ok(false)
    } else if len >= first + count {
        Ok(true)
    } else {
        Err(anyhow!(
            "record has {len} columns; expected {first}, or at least {}",
            first + count
        )
        .into())
    }
}

fn parse_post_body(s: &str) -> Vec<u8> {
    if s != "-" && !s.is_empty() {
        s.as_bytes().to_vec()
    } else {
        Vec::new()
    }
}

fn parse_parenthesized_tuples<T, F>(s: &str, parse_item: F) -> GigantoImportResult<Vec<T>>
where
    F: Fn(&str) -> GigantoImportResult<T>,
{
    if s == "-" || s.is_empty() {
        return Ok(Vec::new());
    }
    s.split("),(")
        .map(|part| {
            let inner = part.trim_start_matches('(').trim_end_matches(')');
            parse_item(inner)
        })
        .collect()
}

#[cfg(test)]
mod parse_parenthesized_tuples_tests {
    use super::*;

    #[test]
    fn empty_string() {
        let result: Vec<String> =
            parse_parenthesized_tuples("", |inner| Ok(inner.to_string())).unwrap();
        assert_eq!(result, [] as [std::string::String; 0]);
    }

    #[test]
    fn dash_returns_empty() {
        let result: Vec<String> =
            parse_parenthesized_tuples("-", |inner| Ok(inner.to_string())).unwrap();
        assert_eq!(result, [] as [std::string::String; 0]);
    }

    #[test]
    fn single_tuple() {
        let result = parse_parenthesized_tuples("(a,b,c)", |inner| Ok(inner.to_string())).unwrap();
        assert_eq!(result, vec!["a,b,c"]);
    }

    #[test]
    fn multiple_tuples() {
        let result =
            parse_parenthesized_tuples("(a,b),(c,d),(e,f)", |inner| Ok(inner.to_string())).unwrap();
        assert_eq!(result, vec!["a,b", "c,d", "e,f"]);
    }
}

#[cfg(test)]
mod giganto_epoch_decimal_timestamp_tests {
    use super::*;

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_valid() {
        // 2019-07-02 20:45:21.655728123 UTC
        let ts = parse_giganto_epoch_decimal_timestamp("1562093121.655728123").unwrap();
        assert_eq!(ts.as_second(), 1_562_093_121);
        assert_eq!(ts.subsec_nanosecond(), 655_728_123);
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_zero_nanos() {
        let ts = parse_giganto_epoch_decimal_timestamp("1562093121.000000000").unwrap();
        assert_eq!(ts.as_second(), 1_562_093_121);
        assert_eq!(ts.subsec_nanosecond(), 0);
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_one_nanosecond() {
        let ts = parse_giganto_epoch_decimal_timestamp("1562093121.000000001").unwrap();
        assert_eq!(ts.subsec_nanosecond(), 1);
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_max_nanoseconds() {
        let ts = parse_giganto_epoch_decimal_timestamp("1562093121.999999999").unwrap();
        assert_eq!(ts.subsec_nanosecond(), 999_999_999);
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_epoch() {
        let ts = parse_giganto_epoch_decimal_timestamp("0.000000000").unwrap();
        assert_eq!(ts.as_second(), 0);
        assert_eq!(ts.subsec_nanosecond(), 0);
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_missing_dot() {
        assert!(parse_giganto_epoch_decimal_timestamp("1562093121").is_err());
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_invalid_seconds() {
        assert!(parse_giganto_epoch_decimal_timestamp("invalid.123456789").is_err());
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_invalid_nanos() {
        assert!(parse_giganto_epoch_decimal_timestamp("1562093121.abc").is_err());
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_empty_string() {
        assert!(parse_giganto_epoch_decimal_timestamp("").is_err());
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_overflow_nanoseconds() {
        // 10-digit nanos should be rejected by Timestamp::new
        assert!(parse_giganto_epoch_decimal_timestamp("1562093121.1000000000").is_err());
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_year_2000() {
        let ts = parse_giganto_epoch_decimal_timestamp("946684800.000000000").unwrap();
        assert_eq!(ts.as_second(), 946_684_800);
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_year_2038() {
        let ts = parse_giganto_epoch_decimal_timestamp("2147483647.999999999").unwrap();
        assert_eq!(ts.as_second(), 2_147_483_647);
        assert_eq!(ts.subsec_nanosecond(), 999_999_999);
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_conversion_to_nanos() {
        let ts = parse_giganto_epoch_decimal_timestamp("1562093121.655728123").unwrap();
        let nanos = i64::try_from(ts.as_nanosecond()).unwrap();
        assert_eq!(nanos, 1_562_093_121_655_728_123);
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_ns_returns_nanoseconds() {
        let ns = parse_giganto_epoch_decimal_timestamp_ns("1700000000.765432111").unwrap();
        assert_eq!(ns, 1_700_000_000_765_432_111);
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_negative() {
        // Large negative seconds with positive subseconds (before Unix epoch)
        // Input: -1000000 seconds + 500000000 nanoseconds = -999999.5 seconds total
        // jiff represents this with truncation toward zero:
        //   as_second() = -999999 (truncated toward zero)
        //   subsec_nanosecond() = -500000000 (remainder, preserving sign)
        let ts = parse_giganto_epoch_decimal_timestamp("-1000000.500000000").unwrap();
        assert_eq!(ts.as_second(), -999_999);
        assert_eq!(ts.subsec_nanosecond(), -500_000_000);
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_negative_one_second() {
        // Negative one second with small nanos
        // Input: -1 seconds + 1 nanosecond = -0.999999999 seconds total
        // jiff represents this with truncation toward zero:
        //   as_second() = 0 (truncated toward zero)
        //   subsec_nanosecond() = -999999999 (remainder, preserving sign)
        let ts = parse_giganto_epoch_decimal_timestamp("-1.000000001").unwrap();
        assert_eq!(ts.as_second(), 0);
        assert_eq!(ts.subsec_nanosecond(), -999_999_999);
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_negative_fractional() {
        // Small negative fraction less than 1 second
        // Note: "-0" parses as 0, so this represents a positive timestamp (0.5 seconds)
        let ts = parse_giganto_epoch_decimal_timestamp("-0.500000000").unwrap();
        assert_eq!(ts.as_second(), 0);
        assert_eq!(ts.subsec_nanosecond(), 500_000_000);
    }

    #[test]
    fn parse_giganto_epoch_decimal_timestamp_negative_ns_conversion() {
        // Verify nanosecond conversion for negative timestamps
        // Total: -1000000 * 1e9 + 500000000 = -999999500000000 nanoseconds
        let ns = parse_giganto_epoch_decimal_timestamp_ns("-1000000.500000000").unwrap();
        assert_eq!(ns, -999_999_500_000_000);
    }
}

#[cfg(test)]
mod giganto_rfc3339_timestamp_tests {
    use super::*;

    const RFC3339_SAMPLE: &str = "2026-06-12T05:06:10.522174019+00:00";

    #[test]
    fn parse_giganto_rfc3339_timestamp_ns_valid() {
        let ns = parse_giganto_rfc3339_timestamp_ns(RFC3339_SAMPLE).unwrap();
        assert_eq!(ns, 1_781_240_770_522_174_019);
    }

    #[test]
    fn parse_giganto_rfc3339_timestamp_ns_rejects_epoch_decimal() {
        assert!(parse_giganto_rfc3339_timestamp_ns("1700000000.765432111").is_err());
    }

    #[test]
    fn parse_giganto_rfc3339_timestamp_ns_invalid() {
        assert!(parse_giganto_rfc3339_timestamp_ns("not-a-datetime").is_err());
    }
}
