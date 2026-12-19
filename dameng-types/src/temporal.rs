//! DATE, TIME and TIMESTAMP values in DM's packed form (DmdbTimestamp in DM's JDBC driver).

use chrono::{Datelike, Duration, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, Timelike};
use std::fmt;

/// DM's range for an offset: -12:59 to +14:00, in minutes.
const ZONE_MINUTES: std::ops::RangeInclusive<i32> = -779..=840;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Temporal {
    Date(NaiveDate),
    Time(NaiveTime),
    Timestamp(NaiveDateTime),
    /// The wall time as written, and its offset.
    TimeTz(NaiveTime, FixedOffset),
    TimestampTz(NaiveDateTime, FixedOffset),
}

impl Temporal {
    /// The wire width names the type: DATE 3, TIME 5, TIME_TZ 7, DATETIME 8, DATETIME2 9,
    /// DATETIME_TZ 10, DATETIME2_TZ 11.
    pub fn decode(data: &[u8]) -> Option<Self> {
        let timestamp = |nanos: u32| -> Option<NaiveDateTime> {
            Some(date_part(&data[0..3])?.and_time(time_part(&data[3..6], nanos)?))
        };
        match data.len() {
            3 => date_part(data).map(Temporal::Date),
            5 => time_part(&data[0..3], micros(&data[2..5])?).map(Temporal::Time),
            7 => Some(Temporal::TimeTz(
                time_part(&data[0..3], micros(&data[2..5])?)?,
                zone(&data[5..7])?,
            )),
            8 => timestamp(micros(&data[5..8])?).map(Temporal::Timestamp),
            9 => timestamp(nanos(&data[5..9])?).map(Temporal::Timestamp),
            10 => Some(Temporal::TimestampTz(
                timestamp(micros(&data[5..8])?)?,
                zone(&data[8..10])?,
            )),
            11 => Some(Temporal::TimestampTz(
                timestamp(nanos(&data[5..9])?)?,
                zone(&data[9..11])?,
            )),
            _ => None,
        }
    }

    /// Moves a TIMESTAMP's wall clock by `minutes`; other values are returned unchanged.
    pub fn shifted(self, minutes: i32) -> Self {
        match self {
            Temporal::Timestamp(value) if minutes != 0 => value
                .checked_add_signed(Duration::minutes(i64::from(minutes)))
                .map_or(self, Temporal::Timestamp),
            _ => self,
        }
    }
}

impl fmt::Display for Temporal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Temporal::Date(value) => write!(f, "{value}"),
            Temporal::Time(value) => write!(f, "{value}"),
            Temporal::Timestamp(value) => write!(f, "{value}"),
            Temporal::TimeTz(value, offset) => write!(f, "{value} {offset}"),
            Temporal::TimestampTz(value, offset) => write!(f, "{value} {offset}"),
        }
    }
}

/// A 15-bit year that can be negative, a 4-bit month split across two bytes and a 5-bit day.
fn date_part(b: &[u8]) -> Option<NaiveDate> {
    let raw = u16::from_le_bytes([b[0], b[1]]);
    let year = if (raw & 0x7FFF) > 9999 {
        i32::from((raw | 0x8000) as i16)
    } else {
        i32::from(raw & 0x7FFF)
    };
    let month = u32::from((b[1] >> 7) & 0x01) | (u32::from(b[2] & 0x07) << 1);
    let day = u32::from((b[2] >> 3) & 0x1F);
    NaiveDate::from_ymd_opt(year, month, day)
}

fn time_part(b: &[u8], nanos: u32) -> Option<NaiveTime> {
    let hour = u32::from(b[0] & 0x1F);
    let minute = u32::from((b[0] >> 5) & 0x07) | (u32::from(b[1] & 0x07) << 3);
    let second = u32::from((b[1] >> 3) & 0x1F) | (u32::from(b[2] & 0x01) << 5);
    NaiveTime::from_hms_nano_opt(hour, minute, second, nanos)
}

/// A 20-bit microsecond fraction starting in the byte that holds the second's high bit.
fn micros(b: &[u8]) -> Option<u32> {
    let value =
        u32::from((b[0] >> 1) & 0x7F) | (u32::from(b[1]) << 7) | (u32::from(b[2] & 0x1F) << 15);
    (value < 1_000_000).then_some(value * 1_000)
}

/// The 30-bit nanosecond fraction of the DATETIME2 widths.
fn nanos(b: &[u8]) -> Option<u32> {
    let value = u32::from((b[0] >> 1) & 0x7F)
        | (u32::from(b[1]) << 7)
        | (u32::from(b[2]) << 15)
        | (u32::from(b[3] & 0x7F) << 23);
    (value < 1_000_000_000).then_some(value)
}

fn zone(b: &[u8]) -> Option<FixedOffset> {
    let minutes = i32::from(i16::from_le_bytes([b[0], b[1]]));
    if !ZONE_MINUTES.contains(&minutes) {
        return None;
    }
    FixedOffset::east_opt(minutes * 60)
}

fn date_bytes(date: NaiveDate) -> [u8; 3] {
    let (year, month, day) = (date.year(), date.month() as i32, date.day() as i32);
    let high = if year >= 0 {
        (year >> 8) | ((month & 1) << 7)
    } else {
        (year >> 8) & (((month & 1) << 7) | 0x7F)
    };
    [
        (year & 0xFF) as u8,
        high as u8,
        (((month & 0x0E) >> 1) | (day << 3)) as u8,
    ]
}

fn time_bytes(time: NaiveTime) -> [u8; 3] {
    let (hour, minute, second) = (time.hour(), time.minute(), time.second());
    [
        (hour | ((minute & 0x07) << 5)) as u8,
        (((minute & 0x38) >> 3) | ((second & 0x1F) << 3)) as u8,
        ((second & 0x20) >> 5) as u8,
    ]
}

fn with_fraction<const N: usize>(head: &[u8], at: usize, fraction: u32) -> [u8; N] {
    let mut out = [0u8; N];
    out[..head.len()].copy_from_slice(head);
    out[at] |= ((fraction & 0x7F) << 1) as u8;
    for (index, shift) in [7u32, 15, 23].into_iter().enumerate() {
        if at + 1 + index < N {
            out[at + 1 + index] = (fraction >> shift) as u8;
        }
    }
    out
}

/// TIME and DATETIME hold microseconds; a finer fraction is rounded half up, as DM's JDBC driver
/// does, short of rolling the value into the next day.
fn round_to_micros(time: NaiveTime) -> NaiveTime {
    let nanos = time.nanosecond();
    let leap = nanos - nanos % 1_000_000_000;
    let micros = (nanos % 1_000_000_000 + 500) / 1000;
    if micros < 1_000_000 {
        return time.with_nanosecond(leap + micros * 1000).unwrap_or(time);
    }
    match time
        .with_nanosecond(0)
        .unwrap_or(time)
        .overflowing_add_signed(Duration::seconds(1))
    {
        (next, 0) => next,
        _ => NaiveTime::from_hms_micro_opt(23, 59, 59, 999_999).unwrap_or(time),
    }
}

/// DATE: 3 bytes.
pub fn encode_date(date: NaiveDate) -> [u8; 3] {
    date_bytes(date)
}

/// TIME: 5 bytes, microseconds.
pub fn encode_time(time: NaiveTime) -> [u8; 5] {
    let time = round_to_micros(time);
    with_fraction::<5>(&time_bytes(time), 2, time.nanosecond() / 1000)
}

/// DATETIME: 8 bytes, microseconds.
pub fn encode_datetime(value: NaiveDateTime) -> [u8; 8] {
    let time = round_to_micros(value.time());
    let mut head = [0u8; 6];
    head[..3].copy_from_slice(&date_bytes(value.date()));
    head[3..].copy_from_slice(&time_bytes(time));
    with_fraction::<8>(&head, 5, time.nanosecond() / 1000)
}

/// DATETIME2: 9 bytes, nanoseconds.
pub fn encode_datetime2(value: NaiveDateTime) -> [u8; 9] {
    let time = value.time();
    let mut head = [0u8; 6];
    head[..3].copy_from_slice(&date_bytes(value.date()));
    head[3..].copy_from_slice(&time_bytes(time));
    with_fraction::<9>(&head, 5, time.nanosecond() % 1_000_000_000)
}

/// `YYYY-MM-DD`.
pub fn parse_date(text: &str) -> Option<NaiveDate> {
    let bytes = text.as_bytes();
    let shaped = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, b)| index == 4 || index == 7 || b.is_ascii_digit());
    if !shaped {
        return None;
    }
    NaiveDate::parse_from_str(text, "%Y-%m-%d").ok()
}

/// `HH:MM:SS` with up to nine fraction digits, and how many fraction digits it had.
pub fn parse_time(text: &str) -> Option<(NaiveTime, usize)> {
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (text, None),
    };
    let bytes = whole.as_bytes();
    let shaped = bytes.len() == 8
        && bytes[2] == b':'
        && bytes[5] == b':'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, b)| index == 2 || index == 5 || b.is_ascii_digit());
    if !shaped {
        return None;
    }
    let digits = fraction.unwrap_or("");
    if fraction.is_some()
        && (digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let field = |range: std::ops::Range<usize>| whole[range].parse::<u32>().ok();
    let nanos = if digits.is_empty() {
        0
    } else {
        digits.parse::<u32>().ok()? * 10u32.pow(9 - digits.len() as u32)
    };
    let time = NaiveTime::from_hms_nano_opt(field(0..2)?, field(3..5)?, field(6..8)?, nanos)?;
    Some((time, digits.len()))
}

/// `YYYY-MM-DD`, optionally followed by a space and a `parse_time` time.
pub fn parse_timestamp(text: &str) -> Option<(NaiveDateTime, usize)> {
    match text.split_once(' ') {
        Some((date, time)) => {
            let (time, digits) = parse_time(time)?;
            Some((parse_date(date)?.and_time(time), digits))
        }
        None => Some((parse_date(text)?.and_time(NaiveTime::MIN), 0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn decoded(bytes: &str) -> String {
        Temporal::decode(&hex(bytes)).unwrap().to_string()
    }

    // Values DM 8.1 sent, and the text DM casts them to.
    #[test]
    fn packed_values_decode_by_width() {
        assert_eq!(decoded("e8077b"), "2024-06-15");
        assert_eq!(decoded("0a69010000"), "10:08:45");
        assert_eq!(decoded("4CC4111418"), "12:34:56.789");
        assert_eq!(decoded("e8077b0a69010000"), "2024-06-15 10:08:45");
        assert_eq!(decoded("E887324CC40194B70E"), "2024-05-06 12:34:56.123456");
        assert_eq!(decoded("4CC4111418B6FE"), "12:34:56.789 -05:30");
        assert_eq!(
            decoded("E887324CC441420FB6FE"),
            "2024-05-06 12:34:56.500 -05:30"
        );
        assert_eq!(
            decoded("E887324CC4010000E001"),
            "2024-05-06 12:34:56 +08:00"
        );
        assert_eq!(
            decoded("E887324CC40194B70EE001"),
            "2024-05-06 12:34:56.123456 +08:00"
        );
    }

    #[test]
    fn offsets_down_to_minus_12_59_decode() {
        // TIME '00:00:00 -12:59' as DM 8.1 sent it.
        assert_eq!(decoded("0000000000f5fc"), "00:00:00 -12:59");
        assert_eq!(decoded("000000000030fd"), "00:00:00 -12:00");
        assert_eq!(decoded("00000000004803"), "00:00:00 +14:00");
        assert_eq!(Temporal::decode(&hex("0000000000f4fc")), None);
    }

    #[test]
    fn unknown_widths_are_refused() {
        assert_eq!(Temporal::decode(&[1, 2, 3, 4]), None);
    }

    // TIMESTAMP WITH LOCAL TIME ZONE 2024-02-29 23:59:59.25 as DM 8.1 sent it from a +08:00
    // database, read in a +00:00 session.
    #[test]
    fn local_time_zone_values_shift_into_the_session() {
        let wire = Temporal::decode(&hex("e807e977df21a107")).unwrap();
        assert_eq!(wire.to_string(), "2024-02-29 23:59:59.250");
        assert_eq!(wire.shifted(-480).to_string(), "2024-02-29 15:59:59.250");
        assert_eq!(wire.shifted(0), wire);
    }

    #[test]
    fn encoded_values_decode_to_themselves() {
        let stamp = NaiveDate::from_ymd_opt(2024, 2, 29)
            .unwrap()
            .and_hms_micro_opt(23, 59, 59, 250_000)
            .unwrap();
        assert_eq!(hex("e807e977df21a107"), encode_datetime(stamp));
        assert_eq!(
            Temporal::decode(&encode_datetime2(stamp)),
            Some(Temporal::Timestamp(stamp))
        );
        let date = NaiveDate::from_ymd_opt(2024, 6, 15).unwrap();
        assert_eq!(encode_date(date), [0xe8, 0x07, 0x7b]);
        let negative = NaiveDate::from_ymd_opt(-44, 3, 15).unwrap();
        assert_eq!(
            Temporal::decode(&encode_date(negative)),
            Some(Temporal::Date(negative))
        );
        let time = NaiveTime::from_hms_micro_opt(12, 34, 56, 789_000).unwrap();
        assert_eq!(encode_time(time).to_vec(), hex("4CC4111418"));
        let nanos = NaiveTime::from_hms_nano_opt(1, 2, 3, 123_456_789).unwrap();
        let date_time = date.and_time(nanos);
        assert_eq!(
            Temporal::decode(&encode_datetime2(date_time)),
            Some(Temporal::Timestamp(date_time))
        );
    }

    #[test]
    fn finer_fractions_round_half_up_without_leaving_the_day() {
        let time = NaiveTime::from_hms_nano_opt(1, 2, 3, 123_456_500).unwrap();
        assert_eq!(
            Temporal::decode(&encode_time(time)),
            Some(Temporal::Time(
                NaiveTime::from_hms_micro_opt(1, 2, 3, 123_457).unwrap()
            ))
        );
        let late = NaiveTime::from_hms_nano_opt(23, 59, 59, 999_999_700).unwrap();
        assert_eq!(
            Temporal::decode(&encode_time(late)),
            Some(Temporal::Time(
                NaiveTime::from_hms_micro_opt(23, 59, 59, 999_999).unwrap()
            ))
        );
    }

    #[test]
    fn fractions_round_on_both_sides_of_half_a_microsecond() {
        let micro = |h, m, s, us| NaiveTime::from_hms_micro_opt(h, m, s, us).unwrap();
        let nano = |h, m, s, ns| NaiveTime::from_hms_nano_opt(h, m, s, ns).unwrap();
        for (value, rounded) in [
            (nano(12, 34, 56, 123_456_123), micro(12, 34, 56, 123_456)),
            (nano(12, 34, 56, 123_456_499), micro(12, 34, 56, 123_456)),
            (nano(12, 34, 56, 123_456_500), micro(12, 34, 56, 123_457)),
            (nano(12, 34, 56, 999_999_499), micro(12, 34, 56, 999_999)),
            (nano(12, 34, 56, 999_999_500), micro(12, 34, 57, 0)),
            (nano(23, 59, 59, 999_999_499), micro(23, 59, 59, 999_999)),
            (nano(23, 59, 59, 999_999_500), micro(23, 59, 59, 999_999)),
        ] {
            assert_eq!(round_to_micros(value), rounded, "{value}");
            assert_eq!(
                Temporal::decode(&encode_time(value)),
                Some(Temporal::Time(rounded)),
                "{value}"
            );
        }
        let date = NaiveDate::from_ymd_opt(2024, 2, 29).unwrap();
        assert_eq!(
            Temporal::decode(&encode_datetime(date.and_time(nano(
                23,
                59,
                59,
                999_999_500
            )))),
            Some(Temporal::Timestamp(
                date.and_time(micro(23, 59, 59, 999_999))
            ))
        );
    }

    #[test]
    fn bind_text_parses_in_the_documented_forms() {
        assert_eq!(
            parse_date("2024-02-29"),
            NaiveDate::from_ymd_opt(2024, 2, 29)
        );
        for bad in [
            "2024-2-29",
            "2024-02-30",
            "24-02-29",
            " 2024-02-29",
            "2024-02-29 ",
        ] {
            assert_eq!(parse_date(bad), None, "{bad}");
        }
        assert_eq!(
            parse_time("10:08:45"),
            Some((NaiveTime::from_hms_opt(10, 8, 45).unwrap(), 0))
        );
        assert_eq!(
            parse_time("10:08:45.123456789"),
            Some((
                NaiveTime::from_hms_nano_opt(10, 8, 45, 123_456_789).unwrap(),
                9
            ))
        );
        assert_eq!(
            parse_time("10:08:45.5"),
            Some((NaiveTime::from_hms_milli_opt(10, 8, 45, 500).unwrap(), 1))
        );
        for bad in [
            "10:08",
            "10:08:45.",
            "10:08:45.1234567890",
            "25:00:00",
            "1:08:45",
        ] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
        let (stamp, digits) = parse_timestamp("2024-02-29 23:59:59.25").unwrap();
        assert_eq!(stamp.to_string(), "2024-02-29 23:59:59.250");
        assert_eq!(digits, 2);
        assert_eq!(
            parse_timestamp("2024-02-29").map(|(value, _)| value.to_string()),
            Some("2024-02-29 00:00:00".to_string())
        );
        assert_eq!(parse_timestamp("2024-02-29T10:00:00"), None);
    }
}
