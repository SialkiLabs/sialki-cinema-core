//! RFC 8785 JSON Canonicalization Scheme.

use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, PartialEq, Eq)]
pub enum CanonError {
    NonFiniteNumber,
    UnsafeInteger,
    NestingLimit,
}

pub fn parse_ijson(text: &str) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_str(text);
    let value = IjsonValue::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(value.0)
}

const SAFE_INT_MAX: i64 = 9007199254740991;
const MAX_NESTING: u32 = 256;

struct IjsonValue(Value);

impl<'de> serde::Deserialize<'de> for IjsonValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(IjsonVisitor).map(IjsonValue)
    }
}

struct IjsonVisitor;

impl<'de> serde::de::Visitor<'de> for IjsonVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("an I-JSON value")
    }

    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Value, E> {
        if !(-SAFE_INT_MAX..=SAFE_INT_MAX).contains(&v) {
            return Err(E::custom("Unsafe integer outside IEEE 754 safe range"));
        }
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Value, E> {
        if v > SAFE_INT_MAX as u64 {
            return Err(E::custom("Unsafe integer outside IEEE 754 safe range"));
        }
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        let n = serde_json::Number::from_f64(v)
            .ok_or_else(|| E::custom("Non finite number"))?;
        Ok(Value::Number(n))
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        IjsonValue::deserialize(d).map(|v| v.0)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<IjsonValue>()? {
            items.push(item.0);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some((key, value)) = map.next_entry::<String, IjsonValue>()? {
            if out.contains_key(&key) {
                return Err(serde::de::Error::custom("Duplicate JSON key"));
            }
            out.insert(key, value.0);
        }
        Ok(Value::Object(out))
    }
}

/// ECMAScript Number::toString for a finite f64, per RFC 8785 section 3.2.2.3.
pub fn serialize_number(v: f64) -> Result<String, CanonError> {
    if !v.is_finite() {
        return Err(CanonError::NonFiniteNumber);
    }
    if v == 0.0 {
        return Ok("0".to_string());
    }
    let negative = v < 0.0;
    let x = v.abs();

    // Decimal exponent position n where x = 0.d1..dk * 10^n. Rust LowerExp
    // always emits d.dddde+x, so n = x_exp + 1 regardless of digit choice.
    let exp_form = format!("{x:e}");
    let (_, exponent) = exp_form.split_once('e').expect("LowerExp always has e");
    let n: i32 = exponent.parse::<i32>().expect("LowerExp exponent is an integer") + 1;

    // Shortest significand search: for each digit count k, find the integer s
    // whose decimal s * 10^(n-k) round trips to x, closest to the exact value
    // of x, choosing the even s on an exact tie (ECMAScript specification).
    // Distances are compared as exact integers: with x = m * 2^e and
    // q = n - k, both s * 10^q and x are scaled by 2^1074 * 5^max(0, -q),
    // giving |s * 5^max(q,0) * 2^(q+1074) - m * 2^(e+1074) * 5^max(0,-q)|.
    // Floating point distances cannot be used: 10^q is not binary exact, so
    // the scaled product drifts by whole units for large significands.
    let bits = x.to_bits();
    let biased = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & 0x000f_ffff_ffff_ffff;
    let (m, e) = if biased == 0 {
        (frac, -1074i32)
    } else {
        (frac | (1u64 << 52), biased - 1075)
    };
    let x_base = BigUint::from_u64(m).shl((e + 1074) as u32);
    let spacing = {
        let up = x.next_up() - x;
        if up.is_finite() {
            up
        } else {
            x - x.next_down()
        }
    };
    let mut k: i32 = 1;
    let digits = loop {
        let q = n - k;
        let neg = (-q).max(0) as u32;
        let unit = BigUint::pow5(q.max(0) as u32).shl((q + 1074) as u32);
        let mut x_scaled = x_base.clone();
        for _ in 0..neg {
            x_scaled = x_scaled.mul_small(5);
        }
        // Approximate center only bounds the candidate window; the slack
        // covers powi representation error, which grows with the exponent.
        let e10 = k - n;
        let (real, width) = if e10 <= 308 {
            let scale = 10f64.powi(e10);
            (x * scale, spacing * scale)
        } else {
            let h = e10 / 2;
            let p1 = 10f64.powi(h);
            let p2 = 10f64.powi(e10 - h);
            ((x * p1) * p2, (spacing * p1) * p2)
        };
        let center = real.round();
        let radius = (0.5 * width).ceil() + 64.0;
        let lo = (center - radius).max(10f64.powi(k - 1)) as i64;
        let hi = (center + radius).min(10f64.powi(k) - 1.0) as i64;
        let mut best: Option<(i64, BigUint)> = None;
        for s in lo..=hi {
            let text = format!("{s}e{}", n - k);
            if text.parse::<f64>() == Ok(x) {
                let distance = unit.mul_small(s as u64).sub_abs(&x_scaled);
                let better = match &best {
                    None => true,
                    Some((bs, bd)) => {
                        distance.cmp(bd) == std::cmp::Ordering::Less
                            || (distance == *bd && s % 2 == 0 && bs % 2 != 0)
                    }
                };
                if better {
                    best = Some((s, distance));
                }
            }
        }
        if let Some((s, _)) = best {
            break s.to_string();
        }
        k += 1;
        assert!(k <= 17, "17 digits always round trip for finite f64");
    };
    let k = digits.len() as i32;

    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let e = n - 1;
        out.push('e');
        if e >= 0 {
            out.push('+');
        } else {
            out.push('-');
        }
        out.push_str(&e.abs().to_string());
    }
    Ok(out)
}

pub fn canonicalize(value: &Value) -> Result<String, CanonError> {
    let mut out = String::new();
    write_value(value, &mut out, 0)?;
    Ok(out)
}

fn write_value(value: &Value, out: &mut String, depth: u32) -> Result<(), CanonError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if !(-SAFE_INT_MAX..=SAFE_INT_MAX).contains(&i) {
                    return Err(CanonError::UnsafeInteger);
                }
            } else if let Some(u) = n.as_u64() {
                if u > SAFE_INT_MAX as u64 {
                    return Err(CanonError::UnsafeInteger);
                }
            }
            let f = n.as_f64().ok_or(CanonError::NonFiniteNumber)?;
            out.push_str(&serialize_number(f)?);
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            if depth + 1 > MAX_NESTING {
                return Err(CanonError::NestingLimit);
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            if depth + 1 > MAX_NESTING {
                return Err(CanonError::NestingLimit);
            }
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by_cached_key(|k| k.encode_utf16().collect::<Vec<u16>>());
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(&map[*key], out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Minimal little endian arbitrary precision unsigned integer, used only for
/// exact ECMAScript significand distance comparisons.
#[derive(Clone, PartialEq, Eq)]
struct BigUint(Vec<u64>);

impl BigUint {
    fn from_u64(v: u64) -> Self {
        if v == 0 {
            BigUint(Vec::new())
        } else {
            BigUint(vec![v])
        }
    }

    fn mul_small(&self, m: u64) -> Self {
        if m == 0 || self.0.is_empty() {
            return BigUint(Vec::new());
        }
        let mut out = Vec::with_capacity(self.0.len() + 1);
        let mut carry = 0u128;
        for &limb in &self.0 {
            let t = limb as u128 * m as u128 + carry;
            out.push(t as u64);
            carry = t >> 64;
        }
        if carry > 0 {
            out.push(carry as u64);
        }
        BigUint(out)
    }

    fn pow5(e: u32) -> Self {
        let mut r = BigUint::from_u64(1);
        for _ in 0..e {
            r = r.mul_small(5);
        }
        r
    }

    fn shl(&self, bits: u32) -> Self {
        if self.0.is_empty() {
            return BigUint(Vec::new());
        }
        let whole = (bits / 64) as usize;
        let part = bits % 64;
        let mut out = vec![0u64; whole];
        if part == 0 {
            out.extend_from_slice(&self.0);
        } else {
            let mut carry = 0u64;
            for &limb in &self.0 {
                out.push((limb << part) | carry);
                carry = limb >> (64 - part);
            }
            if carry > 0 {
                out.push(carry);
            }
        }
        BigUint(out)
    }

    fn sub_abs(&self, other: &Self) -> Self {
        let (a, b) = if self.cmp(other) == std::cmp::Ordering::Less {
            (other, self)
        } else {
            (self, other)
        };
        let mut out = Vec::with_capacity(a.0.len());
        let mut borrow = 0i128;
        for i in 0..a.0.len() {
            let t = a.0[i] as i128 - b.0.get(i).copied().unwrap_or(0) as i128 - borrow;
            if t < 0 {
                out.push((t + (1i128 << 64)) as u64);
                borrow = 1;
            } else {
                out.push(t as u64);
                borrow = 0;
            }
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        BigUint(out)
    }
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
pub fn sha256_bytes(raw: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(raw);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn sha256_canonical(value: &Value) -> Result<String, CanonError> {
    Ok(sha256_bytes(canonicalize(value)?.as_bytes()))
}
