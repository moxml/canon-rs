//! Pure-Rust SHAKE256 (FIPS 202) for the PQ hybrid delegation
//! composite key identifier (moxml/canon-rs#66).
//!
//! The openssl surface available to canon does not expose an XOF
//! squeeze API, so the Keccak-f[1600] sponge is implemented here over
//! the SHAKE256 rate of 136 bytes. It is deterministic, dependency-free
//! and safe for the wasm and C ABI bundles.

const RATE: usize = 136;

/// Keccak-f[1600] rotation offsets, indexed `[x][y]`.
const ROTATION_OFFSETS: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

/// Keccak-f[1600] round constants (FIPS 202 Section 3.2.5).
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Computes the SHAKE256 extendable-output function of `data` and
/// returns the first `length` output bytes (FIPS 202).
#[must_use]
pub fn shake256(data: &[u8], length: usize) -> Vec<u8> {
    let mut state = [0u64; 25];

    // pad10*1 with the SHAKE domain separation suffix 1111 (0x1f).
    let mut padded = data.to_vec();
    padded.push(0x1f);
    let pad_len = (RATE - (padded.len() % RATE)) % RATE;
    padded.resize(padded.len() + pad_len, 0);
    let last = padded.len() - 1;
    padded[last] |= 0x80;

    for block in padded.chunks_exact(RATE) {
        absorb_block(&mut state, block);
        keccak_f(&mut state);
    }
    squeeze(&mut state, length)
}

fn absorb_block(state: &mut [u64; 25], block: &[u8]) {
    for (i, &byte) in block.iter().enumerate() {
        state[i >> 3] ^= u64::from(byte) << ((i & 7) * 8);
    }
}

fn squeeze(state: &mut [u64; 25], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    while out.len() < length {
        for i in 0..RATE {
            if out.len() == length {
                break;
            }
            out.push(((state[i >> 3] >> ((i & 7) * 8)) & 0xff) as u8);
        }
        if out.len() < length {
            keccak_f(state);
        }
    }
    out
}

fn keccak_f(state: &mut [u64; 25]) {
    for &round_constant in &ROUND_CONSTANTS {
        // theta
        let mut c = [0u64; 5];
        for (x, slot) in c.iter_mut().enumerate() {
            *slot = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for (x, slot) in d.iter_mut().enumerate() {
            *slot = c[(x + 4) % 5] ^ rotate_left(c[(x + 1) % 5], 1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }

        // rho and pi
        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                let nx = y;
                let ny = (2 * x + 3 * y) % 5;
                b[nx + 5 * ny] = rotate_left(state[x + 5 * y], ROTATION_OFFSETS[x][y]);
            }
        }

        // chi
        for y in 0..5 {
            for x in 0..5 {
                let bx = b[x + 5 * y];
                let bx1 = b[(x + 1) % 5 + 5 * y];
                let bx2 = b[(x + 2) % 5 + 5 * y];
                state[x + 5 * y] = bx ^ ((!bx1) & bx2);
            }
        }

        // iota
        state[0] ^= round_constant;
    }
}

fn rotate_left(value: u64, shift: u32) -> u64 {
    if shift == 0 {
        value
    } else {
        value.rotate_left(shift)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn shake256_matches_fips_202_vectors() {
        // FIPS 202 / NIST ACVP SHAKE256("") and SHAKE256("abc").
        assert_eq!(
            hex(&shake256(b"", 32)),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
        assert_eq!(
            hex(&shake256(b"abc", 32)),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );
        assert_eq!(
            hex(&shake256(b"abc", 64)),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739\
             d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"
        );
    }

    #[test]
    fn shake256_handles_rate_boundaries() {
        // 135, 136 and 137-byte inputs exercise the single-byte pad,
        // the 0x1f | 0x80 shared pad byte and the two-block padding.
        let cases: &[(usize, &str)] = &[
            (
                135,
                "55b991ece1e567b6e7c2c714444dd201cd51f4f3832d08e1d26bebc63e07a3d7",
            ),
            (
                136,
                "8fcc5a08f0a1f6827c9cf64ee8d16e0443106359ca6c8efd230759256f44996a",
            ),
            (
                137,
                "a44e1a438dad6273d540be65ee26386c59588efb09139dc086385d2db0c25782",
            ),
        ];
        for (length, expected) in cases {
            let data = vec![b'a'; *length];
            assert_eq!(hex(&shake256(&data, 32)), *expected, "length {length}");
        }
    }
}
