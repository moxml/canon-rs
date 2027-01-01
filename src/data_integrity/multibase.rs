//! Multibase encodings used by Data Integrity proofs, Multikeys and
//! agent-payload envelopes: base58-btc (`z`, Ed25519 proofValue and
//! `did:key` keys), base64-url-nopad (`u`, post-quantum proofValue and
//! Multikey keys) and hex (`f`).
//!
//! Mirrors Ruby `Canon::DataIntegrity::Multibase`.

use crate::error::{Error, Result};

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The multibase alphabets canon emits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultibaseBase {
    /// Base58-btc with the `z` prefix (Bitcoin alphabet).
    Base58Btc,
    /// Unpadded base64-url with the `u` prefix (RFC 4648 Section 5).
    Base64Url,
}

fn multibase_error(message: impl Into<String>) -> Error {
    Error::DataIntegrity {
        reason: "invalid_multibase".to_string(),
        message: message.into(),
    }
}

/// Encodes `bytes` with the given multibase prefix.
///
/// # Errors
///
/// Returns [`Error::DataIntegrity`] with reason `invalid_multibase` only
/// for an internal encoding failure; the supported encodings cannot
/// fail.
pub fn encode(bytes: &[u8], base: MultibaseBase) -> Result<String> {
    match base {
        MultibaseBase::Base58Btc => Ok(format!("z{}", base58_encode(bytes))),
        MultibaseBase::Base64Url => Ok(format!("u{}", base64url_encode(bytes))),
    }
}

/// Decodes a multibase-encoded string into binary bytes. Recognized
/// prefixes are `z` (base58-btc), `u` (base64-url) and `f` (hex).
///
/// # Errors
///
/// Returns [`Error::DataIntegrity`] with reason `invalid_multibase` for
/// an empty value, an unknown prefix or a malformed body.
pub fn decode(text: &str) -> Result<Vec<u8>> {
    if text.is_empty() {
        return Err(multibase_error(
            "multibase value must be a non-empty String",
        ));
    }
    let prefix = text.as_bytes()[0];
    let body = &text[1..];
    match prefix {
        b'z' => base58_decode(body),
        b'u' => base64url_decode(body),
        b'f' => decode_hex(body),
        other => Err(multibase_error(format!(
            "unsupported multibase prefix {:?}",
            other as char
        ))),
    }
}

/// The multibase prefix for raw bytes, or `None` when the string is not
/// a recognized multibase encoding.
#[must_use]
pub fn prefix(text: &str) -> Option<char> {
    match text.as_bytes().first()? {
        b'z' => Some('z'),
        b'u' => Some('u'),
        b'f' => Some('f'),
        _ => None,
    }
}

/// Base58-btc (Bitcoin alphabet) encoding without the multibase prefix.
#[must_use]
pub fn base58_encode(bytes: &[u8]) -> String {
    let leading = bytes.iter().take_while(|&&byte| byte == 0).count();
    let mut digits: Vec<u8> = bytes.to_vec();
    let mut encoded = Vec::new();
    while digits.iter().any(|&byte| byte != 0) {
        let mut remainder = 0u32;
        let mut quotient = Vec::with_capacity(digits.len());
        for &byte in &digits {
            let value = (remainder << 8) | u32::from(byte);
            quotient.push((value / 58) as u8);
            remainder = value % 58;
        }
        let first_non_zero = quotient
            .iter()
            .position(|&byte| byte != 0)
            .unwrap_or(quotient.len());
        digits = quotient[first_non_zero..].to_vec();
        encoded.push(BASE58_ALPHABET[remainder as usize]);
    }
    encoded.reverse();
    let mut out = vec![b'1'; leading];
    out.extend_from_slice(&encoded);
    String::from_utf8(out).expect("base58 alphabet is ASCII")
}

/// Base58-btc decoding without the multibase prefix.
///
/// # Errors
///
/// Returns [`Error::DataIntegrity`] with reason `invalid_multibase` for
/// an empty body or a character outside the Bitcoin alphabet.
pub fn base58_decode(text: &str) -> Result<Vec<u8>> {
    if text.is_empty() || !text.bytes().all(is_base58_char) {
        return Err(multibase_error("invalid base58-btc multibase body"));
    }
    let leading = text.bytes().take_while(|&byte| byte == b'1').count();
    let mut bytes: Vec<u8> = Vec::new();
    for byte in text.bytes() {
        let digit = BASE58_ALPHABET
            .iter()
            .position(|&candidate| candidate == byte)
            .expect("is_base58_char guarantees a digit") as u32;
        let mut carry = digit;
        for slot in bytes.iter_mut().rev() {
            let value = u32::from(*slot) * 58 + carry;
            *slot = (value & 0xff) as u8;
            carry = value >> 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; leading];
    out.extend_from_slice(&bytes);
    Ok(out)
}

fn is_base58_char(byte: u8) -> bool {
    BASE58_ALPHABET.contains(&byte)
}

/// Unpadded base64-url (RFC 4648 Section 5) encoding.
#[must_use]
pub fn base64url_encode(bytes: &[u8]) -> String {
    base64_encode_with(bytes, BASE64URL_ALPHABET)
}

/// Standard base64 (RFC 4648 Section 4, `A-Za-z0-9+/`) encoding with
/// normal `=` padding (Ruby `[bytes].pack("m0")`). Used by the A2A
/// ML-DSA-65 receipt profile.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = base64_encode_with(bytes, BASE64_ALPHABET);
    while out.len() % 4 != 0 {
        out.push('=');
    }
    out
}

/// Base64-url decoding accepting padded or unpadded input. The input
/// must use the URL alphabet (`A-Za-z0-9_-`) and a length congruent to
/// 0, 2 or 3 modulo 4.
///
/// # Errors
///
/// Returns [`Error::DataIntegrity`] with reason `invalid_multibase` for
/// an empty or malformed body.
pub fn base64url_decode(text: &str) -> Result<Vec<u8>> {
    if text.is_empty()
        || text.len() % 4 == 1
        || !text.bytes().all(|byte| BASE64URL_ALPHABET.contains(&byte))
    {
        return Err(multibase_error("invalid base64-url multibase body"));
    }
    decode_base64_unpadded(text, BASE64URL_ALPHABET)
        .ok_or_else(|| multibase_error("invalid base64-url multibase body"))
}

/// Standard base64 decoding (RFC 4648 Section 4, `A-Za-z0-9+/`)
/// accepting normal padding (zero, one or two `=` at the end). Used by
/// the A2A ML-DSA-65 receipt profile.
///
/// # Errors
///
/// Returns [`Error::DataIntegrity`] with reason `invalid_multibase` for
/// an empty or malformed body.
pub fn base64_decode(text: &str) -> Result<Vec<u8>> {
    let body = text
        .strip_suffix("==")
        .or_else(|| text.strip_suffix('='))
        .unwrap_or(text);
    if body.is_empty()
        || body.contains('=')
        || body.len() % 4 == 1
        || !body.bytes().all(|byte| BASE64_ALPHABET.contains(&byte))
    {
        return Err(multibase_error("invalid base64 body"));
    }
    let decoded = decode_base64_unpadded(body, BASE64_ALPHABET)
        .ok_or_else(|| multibase_error("invalid base64 body"))?;
    if base64_encode_with(&decoded, BASE64_ALPHABET) != body {
        return Err(multibase_error("invalid base64 body"));
    }
    Ok(decoded)
}

/// Strict canonical unpadded base64-url decoding (RFC 7515 Section 2):
/// the text must be non-empty, use the URL alphabet only, have a length
/// not congruent to 1 modulo 4, and round-trip byte-identically through
/// [`base64url_encode`]. Returns `None` otherwise.
#[must_use]
pub fn decode_base64url_strict(text: &str) -> Option<Vec<u8>> {
    if text.is_empty()
        || text.len() % 4 == 1
        || !text.bytes().all(|byte| BASE64URL_ALPHABET.contains(&byte))
    {
        return None;
    }
    let decoded = decode_base64_unpadded(text, BASE64URL_ALPHABET)?;
    if base64url_encode(&decoded) == text {
        Some(decoded)
    } else {
        None
    }
}

/// Decodes hex text (case-insensitive) into bytes.
///
/// # Errors
///
/// Returns [`Error::DataIntegrity`] with reason `invalid_multibase` for
/// non-hex characters or an odd length.
pub fn decode_hex(text: &str) -> Result<Vec<u8>> {
    if text.len() % 2 != 0 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(multibase_error("invalid hex multibase body"));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = hex_digit(pair[0]);
        let low = hex_digit(pair[1]);
        out.push((high << 4) | low);
    }
    Ok(out)
}

/// Lowercase hex encoding.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_digit(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => unreachable!("caller validated hex digits"),
    }
}

fn base64_encode_with(bytes: &[u8], alphabet: &[u8; 64]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut chunks = bytes.chunks_exact(3);
    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(alphabet[((n >> 18) & 63) as usize] as char);
        out.push(alphabet[((n >> 12) & 63) as usize] as char);
        out.push(alphabet[((n >> 6) & 63) as usize] as char);
        out.push(alphabet[(n & 63) as usize] as char);
    }
    match chunks.remainder() {
        [single] => {
            let n = u32::from(*single) << 16;
            out.push(alphabet[((n >> 18) & 63) as usize] as char);
            out.push(alphabet[((n >> 12) & 63) as usize] as char);
        }
        [first, second] => {
            let n = (u32::from(*first) << 16) | (u32::from(*second) << 8);
            out.push(alphabet[((n >> 18) & 63) as usize] as char);
            out.push(alphabet[((n >> 12) & 63) as usize] as char);
            out.push(alphabet[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Decodes an unpadded base64 body using `alphabet`; `None` when a
/// character is outside the alphabet.
fn decode_base64_unpadded(text: &str, alphabet: &[u8; 64]) -> Option<Vec<u8>> {
    let mut sextets = Vec::with_capacity(text.len().div_ceil(4) * 4);
    for byte in text.bytes() {
        let value = alphabet.iter().position(|&candidate| candidate == byte)?;
        sextets.push(value as u32);
    }
    let mut out = Vec::with_capacity(sextets.len() * 3 / 4);
    for chunk in sextets.chunks(4) {
        match chunk.len() {
            4 => {
                let n = (chunk[0] << 18) | (chunk[1] << 12) | (chunk[2] << 6) | chunk[3];
                out.push((n >> 16) as u8);
                out.push((n >> 8) as u8);
                out.push(n as u8);
            }
            3 => {
                let n = (chunk[0] << 18) | (chunk[1] << 12) | (chunk[2] << 6);
                out.push((n >> 16) as u8);
                out.push((n >> 8) as u8);
            }
            2 => {
                let n = (chunk[0] << 18) | (chunk[1] << 12);
                out.push((n >> 16) as u8);
            }
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_matches_rfc_4648_without_padding() {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff], "-_8"),
        ];
        for (input, expected) in cases {
            assert_eq!(base64url_encode(input), *expected);
            if !text_is_empty(expected) {
                assert_eq!(base64url_decode(expected).expect("decodes"), *input);
            }
        }
        assert_eq!(decode_base64url_strict("Zg").as_deref(), Some(&b"f"[..]));
        assert_eq!(decode_base64url_strict("Zh"), None);
        assert_eq!(decode_base64url_strict("Zg=="), None);
    }

    fn text_is_empty(text: &str) -> bool {
        text.is_empty()
    }

    #[test]
    fn base58btc_round_trips_with_leading_zeroes() {
        let cases: &[(&[u8], &str)] = &[
            (&[], ""),
            (&[0], "1"),
            (&[0, 0, 1], "112"),
            (&[0x00, 0x28, 0x7f, 0xb4, 0xcd], "1233QC4"),
            (b"hello world", "StV1DL6CwTryKyV"),
            (b"minimum", "59Usy2xJsE"),
        ];
        for (input, expected) in cases {
            assert_eq!(base58_encode(input), *expected);
            if !input.is_empty() {
                assert_eq!(base58_decode(expected).expect("decodes"), *input);
            }
        }
        assert!(base58_decode("").is_err());
        // A secp256k1-style Ed25519 Multikey round-trips through the
        // canonical did:key base58btc body.
        let multikey =
            decode_hex("ed01d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .expect("hex");
        assert_eq!(
            base58_encode(&multikey),
            "6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw"
        );
        assert_eq!(
            base58_decode("6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw").expect("decodes"),
            multikey
        );
        assert!(base58_decode("0OIl").is_err());
    }

    #[test]
    fn multibase_prefixes_round_trip() {
        let bytes = b"minimum";
        assert_eq!(
            decode(&encode(bytes, MultibaseBase::Base64Url).expect("encodes")).expect("decodes"),
            bytes
        );
        assert_eq!(
            decode(&encode(bytes, MultibaseBase::Base58Btc).expect("encodes")).expect("decodes"),
            bytes
        );
        assert_eq!(decode("f6d696e696d756d").expect("hex"), bytes);
        assert_eq!(prefix("zabc"), Some('z'));
        assert_eq!(prefix("xabc"), None);
        assert!(decode("").is_err());
        assert!(decode("xabc").is_err());
    }
}
