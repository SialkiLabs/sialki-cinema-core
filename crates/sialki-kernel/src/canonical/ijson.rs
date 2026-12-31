//! Bound the JSON tree and classify numbers before any floating point conversion.
use super::SAFE_INT_MAX;
use serde_json::{Map, Number, Value};

pub fn parse_ijson(text: &str) -> Result<Value, String> {
    let mut parser = Parser { rest: text, remaining: 1_000_000 };
    let value = parser.value(0)?;
    parser.space();
    if !parser.rest.is_empty() {
        return Err("Trailing JSON data".into());
    }
    Ok(value)
}

struct Parser<'a> {
    rest: &'a str,
    remaining: usize,
}

impl<'a> Parser<'a> {
    fn space(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t', '\r', '\n']);
    }

    fn take(&mut self, token: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(token) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn string(&mut self) -> Result<String, &'static str> {
        let mut strings = serde_json::Deserializer::from_str(self.rest).into_iter::<String>();
        let value = strings.next().and_then(Result::ok).ok_or("Invalid JSON string")?;
        self.rest = &self.rest[strings.byte_offset()..];
        Ok(value)
    }

    fn value(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth > 127 || self.remaining == 0 {
            return Err("JSON structure exceeds parser limits");
        }
        self.remaining -= 1;
        self.space();
        if self.take("{") {
            let mut fields = Map::new();
            self.space();
            if !self.take("}") {
                loop {
                    let key = self.string()?;
                    if fields.contains_key(&key) {
                        return Err("Duplicate JSON key");
                    }
                    self.space();
                    if !self.take(":") {
                        return Err("Expected JSON colon");
                    }
                    fields.insert(key, self.value(depth + 1)?);
                    self.space();
                    if self.take("}") { break; }
                    if !self.take(",") { return Err("Expected object separator"); }
                    self.space();
                }
            }
            Ok(Value::Object(fields))
        } else if self.take("[") {
            let mut items = Vec::new();
            self.space();
            if !self.take("]") {
                loop {
                    items.push(self.value(depth + 1)?);
                    self.space();
                    if self.take("]") { break; }
                    if !self.take(",") { return Err("Expected array separator"); }
                }
            }
            Ok(Value::Array(items))
        } else if self.rest.starts_with('"') {
            self.string().map(Value::String)
        } else if self.take("true") {
            Ok(Value::Bool(true))
        } else if self.take("false") {
            Ok(Value::Bool(false))
        } else if self.take("null") {
            Ok(Value::Null)
        } else {
            self.number().map(Value::Number)
        }
    }

    fn digits(&mut self) -> Result<&'a str, &'static str> {
        let n = self.rest.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 { return Err("Expected decimal digits"); }
        let (digits, rest) = self.rest.split_at(n);
        self.rest = rest;
        Ok(digits)
    }

    fn number(&mut self) -> Result<Number, &'static str> {
        let start = self.rest;
        let negative = self.take("-");
        let whole = self.digits()?;
        if whole.len() > 1 && whole.starts_with('0') {
            return Err("Leading zero in JSON number");
        }
        let fraction = if self.take(".") { self.digits()? } else { "" };
        let mut exponent = 0i64;
        if self.take("e") || self.take("E") {
            let minus = self.take("-");
            if !minus { self.take("+"); }
            for d in self.digits()?.bytes() {
                exponent = exponent.saturating_mul(10).saturating_add(i64::from(d - b'0'));
            }
            if minus { exponent = -exponent; }
        }

        // Remove only insignificant trailing zeros before locating the decimal point.
        let digits = whole.bytes().chain(fraction.bytes());
        let zeros = digits.clone().rev().take_while(|&d| d == b'0').count();
        let end = whole.len() + fraction.len() - zeros;
        if end == 0 { return Ok(0.into()); }
        let point = exponent.saturating_add(whole.len() as i64);
        if point < end as i64 {
            let token = &start[..start.len() - self.rest.len()];
            let f = token.parse::<f64>().map_err(|_| "Invalid JSON fraction")?;
            if !f.is_finite() || f.fract() == 0.0 {
                return Err("JSON fraction cannot be represented as a finite fraction");
            }
            return Number::from_f64(f).ok_or("Invalid JSON fraction");
        }

        let mut magnitude = 0i64;
        for d in digits.take(end).chain(std::iter::repeat(b'0')).take(point as usize) {
            magnitude = magnitude * 10 + i64::from(d - b'0');
            if magnitude > SAFE_INT_MAX {
                return Err("Unsafe integer outside IEEE 754 safe range");
            }
        }
        Ok(Number::from(if negative { -magnitude } else { magnitude }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_json_structure_and_number_grammar() {
        for raw in ["01", "-01", "1.", ".1", "1e", "1e+-1", "+1", "1 2", "[1,]",
            r#"{"a":0,"\u0061":1}"#, r#"{"x":0,}"#, "null\u{b}", "[- 1]", r#""\uD800""#] {
            assert!(parse_ijson(raw).is_err(), "{raw}");
        }
        assert!(parse_ijson(&format!("{}0{}", "[".repeat(128), "]".repeat(128))).is_err());
        let mut parser = Parser { rest: "[0,0]", remaining: 2 };
        assert!(parser.value(0).is_err());
    }
}
