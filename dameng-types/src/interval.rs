//! INTERVAL values as DM sends them.

/// The field set of an INTERVAL, in DM's numbering (the high byte of its qualifier).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum IntervalKind {
    Year,
    YearToMonth,
    Month,
    Day,
    DayToHour,
    DayToMinute,
    DayToSecond,
    Hour,
    HourToMinute,
    HourToSecond,
    Minute,
    MinuteToSecond,
    Second,
}

impl IntervalKind {
    fn from_code(code: u32) -> Option<Self> {
        use IntervalKind::*;
        Some(match code {
            0 => Year,
            1 => YearToMonth,
            2 => Month,
            3 => Day,
            4 => DayToHour,
            5 => DayToMinute,
            6 => DayToSecond,
            7 => Hour,
            8 => HourToMinute,
            9 => HourToSecond,
            10 => Minute,
            11 => MinuteToSecond,
            12 => Second,
            _ => return None,
        })
    }

    fn is_year_month(self) -> bool {
        matches!(
            self,
            IntervalKind::Year | IntervalKind::YearToMonth | IntervalKind::Month
        )
    }
}

/// An INTERVAL value as DM sends it. YEAR-MONTH intervals are 12 bytes (years, months,
/// qualifier), DAY-TIME intervals 24 bytes (days, hours, minutes, seconds, microseconds,
/// qualifier), each an i32. A negative interval has every field negative. The qualifier is
/// `kind << 8 | leading precision << 4 | fractional precision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmInterval {
    pub kind: IntervalKind,
    pub leading_precision: u8,
    pub fraction_precision: u8,
    pub years: i32,
    pub months: i32,
    pub days: i32,
    pub hours: i32,
    pub minutes: i32,
    pub seconds: i32,
    pub microseconds: i32,
}

impl DmInterval {
    pub fn decode(data: &[u8]) -> Option<Self> {
        let field = |index: usize| -> Option<i32> {
            let bytes = data.get(index * 4..index * 4 + 4)?;
            Some(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        };
        let (qualifier, year_month) = match data.len() {
            12 => (field(2)?, true),
            24 => (field(5)?, false),
            _ => return None,
        };
        let qualifier = u32::try_from(qualifier).ok()?;
        let kind = IntervalKind::from_code(qualifier >> 8)?;
        if kind.is_year_month() != year_month {
            return None;
        }
        let mut interval = DmInterval {
            kind,
            leading_precision: ((qualifier >> 4) & 0x0F) as u8,
            fraction_precision: (qualifier & 0x0F) as u8,
            years: 0,
            months: 0,
            days: 0,
            hours: 0,
            minutes: 0,
            seconds: 0,
            microseconds: 0,
        };
        if year_month {
            interval.years = field(0)?;
            interval.months = field(1)?;
        } else {
            interval.days = field(0)?;
            interval.hours = field(1)?;
            interval.minutes = field(2)?;
            interval.seconds = field(3)?;
            interval.microseconds = field(4)?;
        }
        Some(interval)
    }

    fn is_negative(&self) -> bool {
        [
            self.years,
            self.months,
            self.days,
            self.hours,
            self.minutes,
            self.seconds,
            self.microseconds,
        ]
        .iter()
        .any(|value| *value < 0)
    }
}

impl DmInterval {
    fn parts(&self) -> (bool, String, String) {
        use IntervalKind::*;
        let lead = self.leading_precision;
        let digits = u32::from(self.fraction_precision.min(6));
        let seconds = if digits == 0 {
            self.seconds.unsigned_abs().to_string()
        } else {
            let fraction = self.microseconds.unsigned_abs() / 10u32.pow(6 - digits);
            format!(
                "{}.{:0width$}",
                self.seconds.unsigned_abs(),
                fraction,
                width = digits as usize
            )
        };
        let (y, mo, d, h, mi) = (
            self.years.unsigned_abs(),
            self.months.unsigned_abs(),
            self.days.unsigned_abs(),
            self.hours.unsigned_abs(),
            self.minutes.unsigned_abs(),
        );
        let (value, qualifier) = match self.kind {
            Year => (y.to_string(), format!("YEAR({lead})")),
            YearToMonth => (format!("{y}-{mo}"), format!("YEAR({lead}) TO MONTH")),
            Month => (mo.to_string(), format!("MONTH({lead})")),
            Day => (d.to_string(), format!("DAY({lead})")),
            DayToHour => (format!("{d} {h}"), format!("DAY({lead}) TO HOUR")),
            DayToMinute => (format!("{d} {h}:{mi}"), format!("DAY({lead}) TO MINUTE")),
            DayToSecond => (
                format!("{d} {h}:{mi}:{seconds}"),
                format!("DAY({lead}) TO SECOND({digits})"),
            ),
            Hour => (h.to_string(), format!("HOUR({lead})")),
            HourToMinute => (format!("{h}:{mi}"), format!("HOUR({lead}) TO MINUTE")),
            HourToSecond => (
                format!("{h}:{mi}:{seconds}"),
                format!("HOUR({lead}) TO SECOND({digits})"),
            ),
            Minute => (mi.to_string(), format!("MINUTE({lead})")),
            MinuteToSecond => (
                format!("{mi}:{seconds}"),
                format!("MINUTE({lead}) TO SECOND({digits})"),
            ),
            Second => (seconds, format!("SECOND({lead}, {digits})")),
        };
        (self.is_negative(), value, qualifier)
    }
}

/// DM's own literal for the value, as its clients print it: `INTERVAL '1 2:3:4.500000' DAY(2)
/// TO SECOND(6)`, with the sign before the quote. DM parses it back as the same interval.
impl std::fmt::Display for DmInterval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (negative, value, qualifier) = self.parts();
        let sign = if negative { "-" } else { "" };
        write!(f, "INTERVAL {sign}'{value}' {qualifier}")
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

    // Each pair is the value DM 8.1 sent and the text disql prints for it.
    #[test]
    fn intervals_print_as_dm_literals() {
        let cases = [
            (
                "010000000200000026010000",
                "INTERVAL '1-2' YEAR(2) TO MONTH",
            ),
            (
                "FFFFFFFFFEFFFFFF96010000",
                "INTERVAL -'1-2' YEAR(9) TO MONTH",
            ),
            ("030000000000000026000000", "INTERVAL '3' YEAR(2)"),
            ("000000000700000096020000", "INTERVAL '7' MONTH(9)"),
            (
                "000000000000000096010000",
                "INTERVAL '0-0' YEAR(9) TO MONTH",
            ),
            (
                "010000000200000003000000040000000000000026060000",
                "INTERVAL '1 2:3:4.000000' DAY(2) TO SECOND(6)",
            ),
            (
                "FFFFFFFFFEFFFFFFFDFFFFFFFCFFFFFFE05EF8FF96060000",
                "INTERVAL -'1 2:3:4.500000' DAY(9) TO SECOND(6)",
            ),
            (
                "00000000000000000000000000000000E05EF8FF96060000",
                "INTERVAL -'0 0:0:0.500000' DAY(9) TO SECOND(6)",
            ),
            (
                "030000000000000000000000000000000000000026030000",
                "INTERVAL '3' DAY(2)",
            ),
            (
                "030000000400000000000000000000000000000096040000",
                "INTERVAL '3 4' DAY(9) TO HOUR",
            ),
            (
                "030000000400000005000000000000000000000096050000",
                "INTERVAL '3 4:5' DAY(9) TO MINUTE",
            ),
            (
                "030000000400000005000000060000000000000090060000",
                "INTERVAL '3 4:5:6' DAY(9) TO SECOND(0)",
            ),
            (
                "00000000FCFFFFFF00000000000000000000000096070000",
                "INTERVAL -'4' HOUR(9)",
            ),
            (
                "000000000300000004000000000000000000000096080000",
                "INTERVAL '3:4' HOUR(9) TO MINUTE",
            ),
            (
                "0000000004000000050000000600000060AE0A0096090000",
                "INTERVAL '4:5:6.700000' HOUR(9) TO SECOND(6)",
            ),
            (
                "0000000000000000050000000000000000000000960A0000",
                "INTERVAL '5' MINUTE(9)",
            ),
            (
                "00000000000000000500000006000000C0D40100920B0000",
                "INTERVAL '5:6.12' MINUTE(9) TO SECOND(2)",
            ),
            (
                "0000000000000000000000000500000090D00300960C0000",
                "INTERVAL '5.250000' SECOND(9, 6)",
            ),
            (
                "0000000000000000000000000600000000000000200C0000",
                "INTERVAL '6' SECOND(2, 0)",
            ),
        ];
        for (bytes, expected) in cases {
            let interval = DmInterval::decode(&hex(bytes)).unwrap_or_else(|| panic!("{bytes}"));
            assert_eq!(interval.to_string(), expected);
        }
    }

    #[test]
    fn interval_with_a_mismatched_qualifier_is_not_decoded() {
        // A DAY qualifier on a 12-byte YEAR-MONTH payload, and an undefined kind.
        assert_eq!(DmInterval::decode(&hex("030000000000000026030000")), None);
        assert_eq!(DmInterval::decode(&hex("0300000000000000260D0000")), None);
        assert_eq!(DmInterval::decode(&hex("0300")), None);
    }
}
