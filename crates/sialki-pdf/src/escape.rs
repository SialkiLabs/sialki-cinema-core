//! Typst string literal encoding.
//!
//! Every screenplay character reaches Typst as a string literal, so markup,
//! code mode and content injection are structurally impossible. The encoder
//! escapes the two characters that terminate or continue a string literal and
//! every character that could break a line or a literal.

use std::fmt::Write;

/// Appends `text` to `out` as a complete Typst string literal.
pub(crate) fn string_literal(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' | '\u{2029}' => escape_code_point(out, ch),
            ch if ch.is_control() => escape_code_point(out, ch),
            ch => out.push(ch),
        }
    }
    out.push('"');
}

fn escape_code_point(out: &mut String, ch: char) {
    write!(out, "\\u{{{:x}}}", ch as u32).expect("writing to a String succeeds");
}

#[cfg(test)]
mod tests {
    use super::string_literal;

    fn literal(text: &str) -> String {
        let mut out = String::new();
        string_literal(&mut out, text);
        out
    }

    #[test]
    fn quotes_and_backslashes_are_escaped() {
        assert_eq!(literal(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(literal(r"a\b"), r#""a\\b""#);
        assert_eq!(literal(r"\u{41}"), r#""\\u{41}""#);
    }

    #[test]
    fn markup_and_code_characters_stay_inside_the_literal() {
        let hostile =
            "#import \"@preview/x:1\": *\n#read(\"/etc/passwd\")\n#eval(\"1+1\")\n#panic(\"boom\")";
        let encoded = literal(hostile);
        assert!(encoded.starts_with('"') && encoded.ends_with('"'));
        assert!(!encoded.contains('\n'));
        assert_eq!(unescaped_quotes(&encoded), 0);
        assert!(encoded.contains("#panic"));
    }

    /// Counts quotes that would terminate the literal early.
    fn unescaped_quotes(encoded: &str) -> usize {
        let interior = &encoded[1..encoded.len() - 1];
        let mut count = 0;
        let mut escaped = false;
        for ch in interior.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '"' => count += 1,
                _ => {}
            }
        }
        count
    }

    #[test]
    fn control_and_line_separator_characters_use_code_point_escapes() {
        assert_eq!(literal("a\u{0}b"), r#""a\u{0}b""#);
        assert_eq!(literal("a\u{7f}b"), r#""a\u{7f}b""#);
        assert_eq!(literal("a\u{2028}b"), r#""a\u{2028}b""#);
        assert_eq!(literal("a\tb"), r#""a\tb""#);
    }
}
