//! Exact rational frame arithmetic for the I-16 timing gates.
//!
//! The oracle uses Python fractions.Fraction. This is a clean room i128
//! rational with gcd normalization, never floating point, so frame totals
//! and delivery rate products compare exactly.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rational {
    num: i128,
    den: i128,
}

fn gcd(mut a: i128, mut b: i128) -> i128 {
    a = a.abs();
    b = b.abs();
    while b != 0 {
        let t = b;
        b = a % b;
        a = t;
    }
    a
}

impl Rational {
    pub fn new(num: i128, den: i128) -> Result<Rational, String> {
        if den == 0 {
            return Err("Rational denominator must be nonzero".to_string());
        }
        let sign = if den < 0 { -1 } else { 1 };
        let (num, den) = (num * sign, den * sign);
        let g = gcd(num, den).max(1);
        Ok(Rational {
            num: num / g,
            den: den / g,
        })
    }

    pub fn zero() -> Rational {
        Rational { num: 0, den: 1 }
    }

    pub fn from_int(value: i128) -> Rational {
        Rational { num: value, den: 1 }
    }

    /// Parse a plain decimal string such as "-23.0" or "0.5" exactly.
    pub fn from_decimal(text: &str) -> Result<Rational, String> {
        let text = text.trim();
        let (sign, body) = match text.strip_prefix('-') {
            Some(rest) => (-1i128, rest),
            None => (1i128, text.strip_prefix('+').unwrap_or(text)),
        };
        if body.is_empty() {
            return Err("Empty rational literal".to_string());
        }
        let (int_part, frac_part) = match body.split_once('.') {
            Some((int_part, frac_part)) => (int_part, frac_part),
            None => (body, ""),
        };
        if int_part.is_empty() && frac_part.is_empty() {
            return Err("Empty rational literal".to_string());
        }
        if !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("Rational literal must be a plain decimal".to_string());
        }
        let int_value: i128 = if int_part.is_empty() {
            0
        } else {
            int_part.parse().map_err(|_| "Rational overflow".to_string())?
        };
        let scale = 10i128
            .checked_pow(frac_part.len() as u32)
            .ok_or("Rational overflow")?;
        let frac_value: i128 = if frac_part.is_empty() {
            0
        } else {
            frac_part.parse().map_err(|_| "Rational overflow".to_string())?
        };
        let num = int_value
            .checked_mul(scale)
            .and_then(|v| v.checked_add(frac_value))
            .ok_or("Rational overflow")?;
        Rational::new(sign * num, scale)
    }

    pub fn checked_add(self, other: Rational) -> Result<Rational, String> {
        let num = self
            .num
            .checked_mul(other.den)
            .and_then(|v| v.checked_add(other.num.checked_mul(self.den)?))
            .ok_or("Rational overflow")?;
        let den = self.den.checked_mul(other.den).ok_or("Rational overflow")?;
        Rational::new(num, den)
    }

    pub fn checked_mul(self, other: Rational) -> Result<Rational, String> {
        let num = self.num.checked_mul(other.num).ok_or("Rational overflow")?;
        let den = self.den.checked_mul(other.den).ok_or("Rational overflow")?;
        Rational::new(num, den)
    }

    pub(crate) fn checked_floor(self) -> Option<i128> {
        self.num.checked_div_euclid(self.den)
    }

    pub fn is_zero(self) -> bool {
        self.num == 0
    }
}

impl PartialOrd for Rational {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Rational {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Denominators are positive after normalization, so cross
        // multiplication preserves order without division.
        let left = self.num * other.den;
        let right = other.num * self.den;
        left.cmp(&right)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_sign_and_gcd() {
        assert_eq!(Rational::new(6, 8).unwrap(), Rational::new(3, 4).unwrap());
        assert_eq!(Rational::new(3, -4).unwrap(), Rational::new(-3, 4).unwrap());
        assert_eq!(Rational::new(-3, -4).unwrap(), Rational::new(3, 4).unwrap());
        assert!(Rational::new(1, 0).is_err());
    }

    #[test]
    fn decimal_literals_are_exact() {
        assert_eq!(
            Rational::from_decimal("-23.0").unwrap(),
            Rational::new(-23, 1).unwrap()
        );
        assert_eq!(
            Rational::from_decimal("0.5").unwrap(),
            Rational::new(1, 2).unwrap()
        );
        assert_eq!(
            Rational::from_decimal("-1.5").unwrap(),
            Rational::new(-3, 2).unwrap()
        );
        assert!(Rational::from_decimal("1e3").is_err());
        assert!(Rational::from_decimal("").is_err());
    }

    #[test]
    fn addition_and_multiplication_are_exact() {
        let a = Rational::new(1, 3).unwrap();
        let b = Rational::new(1, 6).unwrap();
        assert_eq!(a.checked_add(b).unwrap(), Rational::new(1, 2).unwrap());
        assert_eq!(a.checked_mul(b).unwrap(), Rational::new(1, 18).unwrap());
        // 24 frames at 24000/1001 fps times the delivery rate equals frames.
        let duration = Rational::new(24 * 1001, 24000).unwrap();
        let rate = Rational::new(24000, 1001).unwrap();
        assert_eq!(duration.checked_mul(rate).unwrap(), Rational::from_int(24));
    }

    #[test]
    fn ordering_matches_cross_multiplication() {
        assert!(Rational::new(30000, 1001).unwrap() > Rational::new(29, 1).unwrap());
        assert!(Rational::new(1, 2).unwrap() < Rational::new(2, 3).unwrap());
        assert_eq!(
            Rational::new(60000, 1001).unwrap(),
            Rational::new(60000, 1001).unwrap()
        );
    }
}