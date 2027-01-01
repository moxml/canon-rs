//! base58btc (the Bitcoin base58 alphabet, multibase prefix `z`) and the
//! strict base64 helpers shared by the Multibase and URL codecs.

/// The base58btc alphabet.
const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Encodes raw bytes as base58btc. Leading zero bytes encode as leading
/// `1` characters.
pub(crate) fn base58_encode(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let leading = bytes.iter().take_while(|&&byte| byte == 0).count();
    // Little-endian base-58 digits of the numeric value.
    let mut digits: Vec<u8> = Vec::new();
    for &byte in &bytes[leading..] {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            let value = u32::from(*digit) * 256 + carry;
            *digit = (value % 58) as u8;
            carry = value / 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(leading + digits.len());
    for _ in 0..leading {
        out.push('1');
    }
    for digit in digits.iter().rev() {
        out.push(ALPHABET[*digit as usize] as char);
    }
    out
}

fn base58_index(byte: u8) -> Option<u8> {
    ALPHABET
        .iter()
        .position(|symbol| *symbol == byte)
        .map(|index| index as u8)
}

/// Decodes base58btc text into raw bytes. Leading `1` characters decode
/// as leading zero bytes; `None` when `text` contains a character
/// outside the base58btc alphabet.
pub(crate) fn base58_decode(text: &str) -> Option<Vec<u8>> {
    let raw = text.as_bytes();
    if raw.is_empty() {
        return Some(Vec::new());
    }
    let leading = raw.iter().take_while(|&&byte| byte == b'1').count();
    // Little-endian base-256 bytes of the numeric value.
    let mut bytes: Vec<u8> = Vec::new();
    for &byte in raw {
        let index = base58_index(byte)?;
        let mut carry = u32::from(index);
        for slot in &mut bytes {
            let value = u32::from(*slot) * 58 + carry;
            *slot = (value & 0xff) as u8;
            carry = value >> 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; leading];
    out.extend(bytes.iter().rev());
    Some(out)
}

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes bytes as standard base64 with padding (base64pad).
pub(crate) fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).copied().map_or(0, u32::from);
        let third = chunk.get(2).copied().map_or(0, u32::from);
        let packed = (first << 16) | (second << 8) | third;
        out.push(BASE64_TABLE[((packed >> 18) & 63) as usize] as char);
        out.push(BASE64_TABLE[((packed >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64_TABLE[((packed >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_TABLE[(packed & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes standard padded base64 strictly (Ruby `unpack1("m0")`
/// semantics: no whitespace, exact padding, zero unused trailing bits).
pub(crate) fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let raw = text.as_bytes();
    if raw.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 4 * 3);
    let chunk_count = raw.len() / 4;
    for (index, chunk) in raw.chunks(4).enumerate() {
        let last = index + 1 == chunk_count;
        let mut values = [0u8; 4];
        let mut pad = 0usize;
        for (position, &byte) in chunk.iter().enumerate() {
            if byte == b'=' {
                if !last || position < 2 {
                    return None;
                }
                pad += 1;
                continue;
            }
            if pad > 0 {
                return None;
            }
            values[position] = base64_value(byte)?;
        }
        if pad == 2 && chunk[2] != b'=' {
            return None;
        }
        if pad == 1 && chunk[3] != b'=' {
            return None;
        }
        let packed = (u32::from(values[0]) << 18)
            | (u32::from(values[1]) << 12)
            | (u32::from(values[2]) << 6)
            | u32::from(values[3]);
        if pad == 2 && values[1] & 0x0f != 0 {
            return None;
        }
        if pad == 1 && values[2] & 0x03 != 0 {
            return None;
        }
        out.push((packed >> 16) as u8);
        if pad < 2 {
            out.push((packed >> 8) as u8);
        }
        if pad < 1 {
            out.push(packed as u8);
        }
    }
    Some(out)
}

/// Encodes bytes as base64url without padding (multibase `u`).
pub(crate) fn base64url_nopad_encode(bytes: &[u8]) -> String {
    base64_encode(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

/// Decodes base64url without padding strictly.
pub(crate) fn base64url_nopad_decode(text: &str) -> Option<Vec<u8>> {
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return None;
    }
    let remainder = text.len() % 4;
    if remainder == 1 {
        return None;
    }
    let mut padded = text.replace('-', "+").replace('_', "/");
    padded.push_str(&"=".repeat((4 - remainder) % 4));
    base64_decode(&padded)
}
