//! RFC 8949 Section 4.2.1 deterministic CBOR encoding.

use crate::error::{Error, Result};

use super::value::CborValue;
use super::MAX_DEPTH;

/// Encodes `value` in the RFC 8949 Section 4.2.1 core deterministic
/// encoding: shortest argument encoding, definite lengths only, map keys
/// sorted bytewise-lexicographically on their deterministic encodings,
/// and the shortest floating-point form that preserves the value (NaN is
/// the half-precision quiet NaN `0xf9 7e00`).
///
/// # Errors
///
/// Returns [`Error::CborEncode`] for a reserved simple value (`24..=31`)
/// or a map with duplicate keys, and [`Error::SizeLimitExceeded`]
/// (`kind: "cbor_depth"`) for nesting past [`MAX_DEPTH`].
pub fn encode_deterministic(value: &CborValue) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    encode_into(value, &mut out, 0)?;
    Ok(out)
}

fn encode_into(value: &CborValue, out: &mut Vec<u8>, depth: usize) -> Result<()> {
    match value {
        CborValue::Unsigned(number) => encode_head(out, 0, *number),
        CborValue::Negative(argument) => encode_head(out, 1, *argument),
        CborValue::Bytes(bytes) => {
            encode_head(out, 2, bytes.len() as u64);
            out.extend_from_slice(bytes);
        }
        CborValue::Text(text) => {
            encode_head(out, 3, text.len() as u64);
            out.extend_from_slice(text.as_bytes());
        }
        CborValue::Array(items) => {
            check_depth(depth)?;
            encode_head(out, 4, items.len() as u64);
            for item in items {
                encode_into(item, out, depth + 1)?;
            }
        }
        CborValue::Map(entries) => {
            check_depth(depth)?;
            let mut pairs: Vec<(Vec<u8>, &CborValue, &CborValue)> =
                Vec::with_capacity(entries.len());
            for (key, item) in entries {
                let mut key_bytes = Vec::new();
                encode_into(key, &mut key_bytes, depth + 1)?;
                pairs.push((key_bytes, key, item));
            }
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            for pair in pairs.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(Error::CborDuplicateKey(pair[1].1.to_string()));
                }
            }
            encode_head(out, 5, pairs.len() as u64);
            for (key_bytes, _, item) in pairs {
                out.extend_from_slice(&key_bytes);
                encode_into(item, out, depth + 1)?;
            }
        }
        CborValue::Tag(tag, inner) => {
            check_depth(depth)?;
            encode_head(out, 6, *tag);
            encode_into(inner, out, depth + 1)?;
        }
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Null => out.push(0xf6),
        CborValue::Undefined => out.push(0xf7),
        CborValue::Simple(value) => match *value {
            0..=19 => out.push(0xe0 | value),
            32..=255 => {
                out.push(0xf8);
                out.push(*value);
            }
            other => {
                return Err(Error::CborEncode(format!(
                    "simple value {other} is reserved (24..=31)"
                )));
            }
        },
        CborValue::Float(value) => encode_float(*value, out),
    }
    Ok(())
}

fn check_depth(depth: usize) -> Result<()> {
    if depth >= MAX_DEPTH {
        return Err(Error::SizeLimitExceeded {
            kind: "cbor_depth".to_string(),
            actual: depth + 1,
            limit: MAX_DEPTH,
        });
    }
    Ok(())
}

/// Preferred serialization of an unsigned argument (RFC 8949 Section
/// 4.2.1): 0..=23 in the initial byte, then uint8 / uint16 / uint32 /
/// uint64 only when the value does not fit the shorter form.
pub(crate) fn encode_head(out: &mut Vec<u8>, major: u8, argument: u64) {
    let prefix = major << 5;
    if argument < 24 {
        out.push(prefix | argument as u8);
    } else if argument <= 0xff {
        out.push(prefix | 24);
        out.push(argument as u8);
    } else if argument <= 0xffff {
        out.push(prefix | 25);
        out.extend_from_slice(&(argument as u16).to_be_bytes());
    } else if argument <= 0xffff_ffff {
        out.push(prefix | 26);
        out.extend_from_slice(&(argument as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&argument.to_be_bytes());
    }
}

/// Preferred floating-point serialization: the shortest of half, single
/// and double precision that preserves the value bit-for-bit (so `-0.0`
/// stays negative); every NaN becomes the canonical half-precision quiet
/// NaN `0xf9 7e00`; infinities become half-precision infinities.
pub(crate) fn encode_float(value: f64, out: &mut Vec<u8>) {
    if value.is_nan() {
        out.extend_from_slice(&[0xf9, 0x7e, 0x00]);
        return;
    }
    let half = f64_to_f16_bits(value);
    if f16_to_f64(half).to_bits() == value.to_bits() {
        out.push(0xf9);
        out.extend_from_slice(&half.to_be_bytes());
        return;
    }
    let single = value as f32;
    if (single as f64).to_bits() == value.to_bits() {
        out.push(0xfa);
        out.extend_from_slice(&single.to_bits().to_be_bytes());
        return;
    }
    out.push(0xfb);
    out.extend_from_slice(&value.to_bits().to_be_bytes());
}

/// Converts an `f64` to IEEE 754 binary16 bits with round-to-nearest-even.
/// Exactness is decided by the caller through the round-trip comparison
/// against [`f16_to_f64`].
pub(crate) fn f64_to_f16_bits(value: f64) -> u16 {
    let bits = value.to_bits();
    let sign = ((bits >> 63) as u16) << 15;
    let exponent = ((bits >> 52) & 0x7ff) as i32;
    let mantissa = bits & 0x000f_ffff_ffff_ffff;

    if exponent == 0x7ff {
        // Infinity or NaN.
        if mantissa == 0 {
            return sign | 0x7c00;
        }
        return sign | 0x7e00 | (((mantissa >> 42) as u16) & 0x03ff);
    }

    let half_exponent = exponent - 1023 + 15;
    if half_exponent >= 0x1f {
        // Overflow to infinity.
        return sign | 0x7c00;
    }
    if half_exponent <= 0 {
        if half_exponent < -10 {
            // Underflow to zero (the sign is kept).
            return sign;
        }
        // Subnormal half: shift the implicit-bit significand into place.
        let full = mantissa | (1u64 << 52);
        let shift = 42 + (1 - half_exponent) as u32;
        let mut half = (full >> shift) as u16;
        let remainder = full & ((1u64 << shift) - 1);
        let round_bit = 1u64 << (shift - 1);
        if remainder > round_bit || (remainder == round_bit && (half & 1) == 1) {
            half += 1;
        }
        return sign | half;
    }
    let mut half = ((half_exponent as u16) << 10) | ((mantissa >> 42) as u16);
    let remainder = mantissa & ((1u64 << 42) - 1);
    let round_bit = 1u64 << 41;
    if remainder > round_bit || (remainder == round_bit && (half & 1) == 1) {
        half += 1;
    }
    sign | half
}

/// Widens IEEE 754 binary16 bits to `f64` exactly.
pub(crate) fn f16_to_f64(bits: u16) -> f64 {
    let sign = u64::from(bits >> 15) << 63;
    let exponent = u64::from((bits >> 10) & 0x1f);
    let fraction = u64::from(bits & 0x03ff);
    let widened = if exponent == 0 {
        if fraction == 0 {
            sign
        } else {
            // Subnormal half: normalize the fraction.
            let mut mantissa = fraction;
            let mut exp: i64 = -14;
            while mantissa & 0x0400 == 0 {
                mantissa <<= 1;
                exp -= 1;
            }
            mantissa &= 0x03ff;
            let f64_exp = (exp + 1023) as u64;
            sign | (f64_exp << 52) | (mantissa << 42)
        }
    } else if exponent == 0x1f {
        sign | (0x7ffu64 << 52) | (fraction << 42)
    } else {
        let f64_exp = exponent + (1023 - 15);
        sign | (f64_exp << 52) | (fraction << 42)
    };
    f64::from_bits(widened)
}
