//! Small, dependency-free scanning and validation helpers shared by PII rules.
//!
//! The matchers in the generic rules were originally written against a
//! `&[char]` view of the input so they could mirror Python regex lookbehind and
//! lookahead semantics exactly. [`chars_with_offsets`] exposes that view while
//! also mapping char indices back to UTF-8 byte offsets, which is what
//! [`PiiMatch`](crate::PiiMatch) spans use.

/// Unicode-aware word character: alphanumeric or `_` (matches Python `\w`).
pub fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// ASCII digit `[0-9]`.
pub fn is_ascii_digit(c: char) -> bool {
    c.is_ascii_digit()
}

/// ASCII alphanumeric `[A-Za-z0-9]`.
pub fn is_ascii_alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

/// ASCII letter `[A-Za-z]`.
pub fn is_ascii_letter(c: char) -> bool {
    c.is_ascii_alphabetic()
}

/// Return the character immediately before char index `index`, if any.
pub fn prev_char(chars: &[char], index: usize) -> Option<char> {
    index.checked_sub(1).and_then(|i| chars.get(i).copied())
}

/// Return the character at char index `index`, if any.
pub fn next_char(chars: &[char], index: usize) -> Option<char> {
    chars.get(index).copied()
}

/// Character immediately before byte offset `byte_index`, if `byte_index` is a
/// valid char boundary within `text`.
pub fn prev_char_at(text: &str, byte_index: usize) -> Option<char> {
    text.get(..byte_index)?.chars().next_back()
}

/// Character starting at byte offset `byte_index`, if `byte_index` is a valid
/// char boundary within `text`.
pub fn next_char_at(text: &str, byte_index: usize) -> Option<char> {
    text.get(byte_index..)?.chars().next()
}

/// Split `text` into its chars and the UTF-8 byte offset of each char.
///
/// `offsets.len() == chars.len() + 1`, and `offsets[chars.len()] == text.len()`.
/// A char-index span `start..end` therefore maps directly to the byte span
/// `offsets[start]..offsets[end]`.
pub fn chars_with_offsets(text: &str) -> (Vec<char>, Vec<usize>) {
    let mut chars = Vec::with_capacity(text.len());
    let mut offsets = Vec::with_capacity(text.len() + 1);
    for (byte, ch) in text.char_indices() {
        chars.push(ch);
        offsets.push(byte);
    }
    offsets.push(text.len());
    (chars, offsets)
}

/// Just the char-index to byte-offset table for `text`.
pub fn char_offsets(text: &str) -> Vec<usize> {
    chars_with_offsets(text).1
}

/// Byte offset of char index `char_index`, clamped to `text.len()` if
/// `char_index` is beyond the final char. The returned offset is always a char
/// boundary.
pub fn byte_offset(text: &str, char_index: usize) -> usize {
    text.char_indices()
        .nth(char_index)
        .map(|(b, _)| b)
        .unwrap_or(text.len())
}

/// Convert a char-index span into a byte span, clamped to the end of `text`.
pub fn char_span_to_bytes(text: &str, start: usize, end: usize) -> (usize, usize) {
    let offsets = char_offsets(text);
    let max = offsets.len() - 1;
    let s = offsets[start.min(max)];
    let e = offsets[end.min(max)];
    (s, e)
}

/// Number of consecutive ASCII digits starting at `start`.
pub fn count_ascii_digits(chars: &[char], start: usize) -> usize {
    chars[start.min(chars.len())..]
        .iter()
        .take_while(|&&c| is_ascii_digit(c))
        .count()
}

/// Require exactly `count` ASCII digits at `start`; return the end index.
pub fn parse_fixed_digits(chars: &[char], start: usize, count: usize) -> Option<usize> {
    let end = start.checked_add(count)?;
    if end <= chars.len() && chars[start..end].iter().all(|&c| is_ascii_digit(c)) {
        Some(end)
    } else {
        None
    }
}

/// Consume `count` ASCII digits, allowing any char accepted by `is_separator`
/// before each digit (including before the first one). Returns the end char
/// index, or `None` if a separator run is followed by a non-digit or EOF.
///
/// This mirrors the classic phone-number pattern
/// `(?:sep*\d){count}` and rejects trailing separators because the final
/// consumed char is always a digit.
pub fn consume_separated_ascii_digits<F>(
    chars: &[char],
    start: usize,
    count: usize,
    is_separator: F,
) -> Option<usize>
where
    F: Fn(char) -> bool,
{
    let mut pos = start;
    for _ in 0..count {
        while pos < chars.len() && is_separator(chars[pos]) {
            pos += 1;
        }
        if pos >= chars.len() || !is_ascii_digit(chars[pos]) {
            return None;
        }
        pos += 1;
    }
    Some(pos)
}

/// Case-insensitive context-label check used to suppress false positives such
/// as `versión 1.2.3.4` being read as an IPv4 address.
///
/// Returns `true` when `before` ends with any label in `labels` followed only
/// by Unicode whitespace. A label match must start at a word boundary (start of
/// string or preceded by a non-word char), so `"versión"` does not match inside
/// `"conversión"`. Matching is Unicode-lowercase based, so accented labels
/// (`versión`, `sección`, `capítulo`, `artículo`) match case-insensitively.
///
/// Callers typically pass a short lookbehind window as `before`; labels must
/// resolve entirely inside that window.
pub fn has_context_label(before: &str, labels: &[&str]) -> bool {
    let chars: Vec<char> = before.to_lowercase().chars().collect();
    let lowered: Vec<Vec<char>> = labels
        .iter()
        .map(|label| label.to_lowercase().chars().collect::<Vec<char>>())
        .filter(|label: &Vec<char>| !label.is_empty())
        .collect();
    for start in 0..chars.len() {
        if start > 0 && is_word_char(chars[start - 1]) {
            continue;
        }
        let rest = &chars[start..];
        for label in &lowered {
            if rest.starts_with(label) {
                let after = &rest[label.len()..];
                if after.iter().all(|c| c.is_whitespace()) {
                    return true;
                }
            }
        }
    }
    false
}

/// Luhn check digit for a payload of decimal digits (0-9 each, without the
/// check digit). Appending the returned digit yields a Luhn-valid sequence.
pub fn luhn_check_digit(digits: &[u8]) -> u8 {
    let mut sum = 0u32;
    let mut double = true;
    for &digit in digits.iter().rev() {
        let mut value = u32::from(digit % 10);
        if double {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
        double = !double;
    }
    ((10 - (sum % 10)) % 10) as u8
}

/// Whether a full decimal digit sequence (payload plus trailing check digit)
/// passes the Luhn checksum.
pub fn is_luhn_valid(digits: &[u8]) -> bool {
    if digits.is_empty() {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &digit in digits.iter().rev() {
        let mut value = u32::from(digit % 10);
        if double {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
        double = !double;
    }
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn char_helpers_and_offsets() {
        assert!(is_word_char('ñ'));
        assert!(is_word_char('_'));
        assert!(!is_word_char('-'));
        assert!(is_ascii_digit('9'));
        assert!(!is_ascii_digit('٩'));
        assert!(is_ascii_alnum('Z'));
        assert!(is_ascii_letter('z'));

        let text = "aé3";
        let (chars, offsets) = chars_with_offsets(text);
        assert_eq!(chars, vec!['a', 'é', '3']);
        assert_eq!(offsets, vec![0, 1, 3, 4]);
        assert_eq!(char_offsets(text), offsets);
        assert_eq!(byte_offset(text, 2), 3);
        assert_eq!(byte_offset(text, 99), 4);
        assert_eq!(char_span_to_bytes(text, 1, 3), (1, 4));
        assert_eq!(char_span_to_bytes(text, 0, 99), (0, 4));
    }

    #[test]
    fn byte_boundary_neighbors() {
        let text = "aé3";
        assert_eq!(prev_char_at(text, 3), Some('é'));
        assert_eq!(next_char_at(text, 3), Some('3'));
        assert_eq!(next_char_at(text, 1), Some('é'));
        assert_eq!(prev_char_at(text, 2), None); // inside 'é'
        assert_eq!(next_char_at(text, 4), None);
        let chars: Vec<char> = text.chars().collect();
        assert_eq!(prev_char(&chars, 0), None);
        assert_eq!(next_char(&chars, 1), Some('é'));
    }

    #[test]
    fn digit_scanning() {
        let chars: Vec<char> = "12.345-67x".chars().collect();
        assert_eq!(count_ascii_digits(&chars, 0), 2);
        assert_eq!(count_ascii_digits(&chars, 99), 0);
        assert_eq!(parse_fixed_digits(&chars, 0, 2), Some(2));
        assert_eq!(parse_fixed_digits(&chars, 0, 3), None);
        let sep = |c: char| matches!(c, '.' | '-');
        assert_eq!(consume_separated_ascii_digits(&chars, 0, 5, sep), Some(6));
        // Six digits are all present (the trailing '-' and '6' are consumed);
        // a seventh digit does not exist, and an eighth fails on 'x'.
        assert_eq!(consume_separated_ascii_digits(&chars, 0, 6, sep), Some(8));
        assert_eq!(consume_separated_ascii_digits(&chars, 0, 7, sep), Some(9));
        assert_eq!(consume_separated_ascii_digits(&chars, 0, 8, sep), None);
        // Trailing separator does not count as a digit.
        let trailing: Vec<char> = "1-".chars().collect();
        assert_eq!(consume_separated_ascii_digits(&trailing, 0, 2, sep), None);
    }

    #[test]
    fn context_labels_respect_case_boundaries_and_accents() {
        let labels = ["versión", "sección", "art.", "v", "n°"];
        assert!(has_context_label("Ver Versión ", &labels));
        assert!(has_context_label("la SECCIÓN\t", &labels));
        assert!(has_context_label("Art.  ", &labels));
        assert!(has_context_label("N° ", &labels));
        assert!(has_context_label("v", &labels));
        assert!(!has_context_label("v1", &labels)); // no whitespace after label
        assert!(!has_context_label("conversión ", &labels)); // inside word
        assert!(!has_context_label("versión 1 ", &labels)); // non-space before IP
        assert!(!has_context_label("", &labels));
    }

    #[test]
    fn luhn_vectors() {
        let payload = [7u8, 9, 9, 2, 7, 3, 9, 8, 7, 1];
        assert_eq!(luhn_check_digit(&payload), 3);
        assert!(is_luhn_valid(&[7, 9, 9, 2, 7, 3, 9, 8, 7, 1, 3]));
        assert!(!is_luhn_valid(&[7, 9, 9, 2, 7, 3, 9, 8, 7, 1, 4]));
        assert!(!is_luhn_valid(&[]));
        assert_eq!(luhn_check_digit(&[]), 0);
    }
}
