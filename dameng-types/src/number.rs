//! DECIMAL, DOUBLE and REAL values as text.

/// DM's binary DECIMAL as exact decimal text (DM's Go driver o.go decodeDecimal). A DECIMAL
/// carries up to 38 significant digits, more than any fixed-width Rust type holds.
pub fn decimal_text(data: &[u8]) -> Option<String> {
    const FLAG_ZERO: u8 = 0x80;
    const FLAG_POSITIVE: i32 = 0xC1;
    const FLAG_NEGATIVE: i32 = 0x3E;
    const NUM_POSITIVE: i32 = 1;
    const NUM_NEGATIVE: i32 = 101;
    const EXP_MIN: i32 = -64;
    const EXP_MAX: i32 = 61;
    const TERMINATOR: u8 = 0x66;

    if data.is_empty() || data.len() > 21 {
        return None;
    }
    if data[0] == FLAG_ZERO || data.len() == 1 {
        return Some("0".to_string());
    }
    let is_positive = data[0] & FLAG_ZERO != 0;
    let flag = i32::from(data[0]);
    let exponent = if is_positive {
        flag - FLAG_POSITIVE
    } else {
        FLAG_NEGATIVE - flag
    };
    if !(EXP_MIN..=EXP_MAX).contains(&exponent) {
        return None;
    }

    let mantissa = &data[1..];
    let mut digits = Vec::with_capacity(mantissa.len());
    for (index, &b) in mantissa.iter().enumerate() {
        if !is_positive && b == TERMINATOR {
            // The encoder writes the terminator only as the last byte of a short negative value.
            if index + 1 != mantissa.len() {
                return None;
            }
            break;
        }
        let digit = if is_positive {
            i32::from(b) - NUM_POSITIVE
        } else {
            NUM_NEGATIVE - i32::from(b)
        };
        if !(0..=99).contains(&digit) {
            return None;
        }
        digits.push(digit);
    }
    // A negative value shorter than the 21-byte slot carries the terminator.
    if !is_positive && data.len() < 21 && mantissa.last() != Some(&TERMINATOR) {
        return None;
    }
    if digits.is_empty() {
        return None;
    }

    let decimal_group = exponent + 1;
    let mut value = String::new();
    if !is_positive {
        value.push('-');
    }
    if decimal_group <= 0 {
        value.push_str("0.");
        for _ in 0..-decimal_group {
            value.push_str("00");
        }
        for digit in &digits {
            value.push_str(&format!("{digit:02}"));
        }
    } else {
        for index in 0..decimal_group as usize {
            match digits.get(index) {
                Some(digit) if index == 0 => value.push_str(&digit.to_string()),
                Some(digit) => value.push_str(&format!("{digit:02}")),
                None => value.push_str("00"),
            }
        }
        if (decimal_group as usize) < digits.len() {
            value.push('.');
            for digit in &digits[decimal_group as usize..] {
                value.push_str(&format!("{digit:02}"));
            }
        }
    }
    if value.contains('.') {
        while value.ends_with('0') {
            value.pop();
        }
        if value.ends_with('.') {
            value.pop();
        }
    }
    Some(value)
}

/// The shortest text that parses back to the same DOUBLE. Plain digits in the range people read
/// that way, DM's own `1E300` form outside it, where plain digits run to hundreds of characters
/// and an unquoted literal of them overflows DM's parser.
pub fn double_text(value: f64) -> String {
    let magnitude = value.abs();
    if magnitude == 0.0 || !value.is_finite() || (1e-5..1e16).contains(&magnitude) {
        format!("{value}")
    } else {
        format!("{value:E}")
    }
}

/// `double_text` for a REAL, shortest at f32 precision.
pub fn real_text(value: f32) -> String {
    let magnitude = value.abs();
    if magnitude == 0.0 || !value.is_finite() || (1e-5..1e16).contains(&magnitude) {
        format!("{value}")
    } else {
        format!("{value:E}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_honors_sign_and_exponent() {
        let cases: [(&[u8], &str); 5] = [
            (&[0x80], "0"),
            (&[0xc2, 0x02], "100"),
            (&[0xc2, 0x52, 0x59], "8188"),
            (&[0xc1, 0x02, 0x18], "1.23"),
            (&[0x3e, 0x64, 0x4e, 0x66], "-1.23"),
        ];
        for (bytes, expected) in cases {
            assert_eq!(
                decimal_text(bytes).as_deref(),
                Some(expected),
                "{bytes:02x?}"
            );
        }
    }

    #[test]
    fn decimal_keeps_high_precision() {
        let mut bytes = vec![0xc1 + 19];
        bytes.extend(std::iter::repeat_n(0x64, 20));
        let text = decimal_text(&bytes).unwrap();
        assert_eq!(text.len(), 40);
        assert!(text.chars().all(|c| c == '9'));
    }

    #[test]
    fn decimal_refuses_text_that_is_not_binary() {
        assert_eq!(decimal_text(b"12.3.4"), None);
        assert_eq!(decimal_text(&[]), None);
    }

    #[test]
    fn doubles_print_shortest_and_round_trip() {
        let cases = [
            (0.0, "0"),
            (1.0, "1"),
            (0.1, "0.1"),
            (1.0 / 3.0, "0.3333333333333333"),
            (123456.789, "123456.789"),
            (1e300, "1E300"),
            (1e-300, "1E-300"),
            (-2.5e-7, "-2.5E-7"),
            (1e16, "1E16"),
            (9007199254740993.0, "9007199254740992"),
            (f64::MAX, "1.7976931348623157E308"),
            (5e-324, "5E-324"),
        ];
        for (value, expected) in cases {
            let text = double_text(value);
            assert_eq!(text, expected);
            assert_eq!(text.parse::<f64>().unwrap(), value);
        }
    }

    #[test]
    fn reals_print_shortest_at_their_own_precision() {
        for (value, expected) in [(0.1f32, "0.1"), (3.4e38f32, "3.4E38"), (1.5f32, "1.5")] {
            assert_eq!(real_text(value), expected);
            assert_eq!(real_text(value).parse::<f32>().unwrap(), value);
        }
    }
}
