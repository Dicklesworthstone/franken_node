//! Shared ECMAScript cooked-string decoding for native capture and migration.
//!
//! Callers establish literal/fragment syntax with their parser, bound input
//! bytes and reject any expression forms they do not admit. Keep UTF-16 until
//! the complete string is assembled: surrogate halves can join across native
//! expression fragments. Legacy decimal/octal escapes remain unsupported.

/// Append a cooked string/template fragment without evaluating guest code.
/// Template CR and CRLF normalize to LF; escape-produced CR does not. A failed
/// decode may have appended a prefix, so callers must discard the whole result.
pub(crate) fn append_cooked_segment(
    text: &str,
    template: bool,
    units: &mut Vec<u16>,
    max_units: usize,
) -> Option<()> {
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let value = if c != '\\' {
            if c == '\r' && template {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                u32::from('\n')
            } else if matches!(c, '\n' | '\r') && !template {
                return None;
            } else {
                u32::from(c)
            }
        } else {
            match chars.next()? {
                '\n' => continue,
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    continue;
                }
                '\u{2028}' | '\u{2029}' => continue,
                'n' => u32::from('\n'),
                'r' => u32::from('\r'),
                't' => u32::from('\t'),
                'b' => 8,
                'f' => 12,
                'v' => 11,
                '0' if !chars.peek().is_some_and(char::is_ascii_digit) => 0,
                '0'..='9' => return None,
                'x' => read_hex(&mut chars, 2)?,
                'u' => {
                    if chars.peek() == Some(&'{') {
                        chars.next();
                        let mut value = 0_u32;
                        let mut count = 0;
                        loop {
                            let c = chars.next()?;
                            if c == '}' {
                                break;
                            }
                            count += 1;
                            value = value.checked_mul(16)?.checked_add(c.to_digit(16)?)?;
                        }
                        if count == 0 {
                            return None;
                        }
                        value
                    } else {
                        read_hex(&mut chars, 4)?
                    }
                }
                escaped => u32::from(escaped),
            }
        };
        if let Ok(unit) = u16::try_from(value) {
            if units.len() >= max_units {
                return None;
            }
            units.push(unit);
        } else {
            let c = char::from_u32(value)?;
            if units.len().checked_add(c.len_utf16())? > max_units {
                return None;
            }
            units.extend(c.encode_utf16(&mut [0_u16; 2]).iter().copied());
        }
    }
    Some(())
}

fn read_hex(chars: &mut impl Iterator<Item = char>, count: usize) -> Option<u32> {
    let mut value = 0;
    for _ in 0..count {
        value = value * 16 + chars.next()?.to_digit(16)?;
    }
    Some(value)
}
