//! Pure-Rust BLAKE2b implementation (RFC 7693).
//!
//! Only the unkeyed variant with a configurable digest size is needed by
//! limpia's hashing layer. The digest size is part of the BLAKE2b parameter
//! block, so a 64-bit digest is not simply a truncation of the 512-bit digest.

const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

#[inline]
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

#[inline]
fn compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let mut m = [0u64; 16];
    for (i, word) in m.iter_mut().enumerate() {
        let base = i * 8;
        *word = u64::from_le_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
            block[base + 4],
            block[base + 5],
            block[base + 6],
            block[base + 7],
        ]);
    }

    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }

    macro_rules! g_round {
        ($($m:expr),+ $(,)?) => {{
            let mi = [$($m),+];
            g(&mut v, 0, 4, 8, 12, mi[0], mi[1]);
            g(&mut v, 1, 5, 9, 13, mi[2], mi[3]);
            g(&mut v, 2, 6, 10, 14, mi[4], mi[5]);
            g(&mut v, 3, 7, 11, 15, mi[6], mi[7]);
            g(&mut v, 0, 5, 10, 15, mi[8], mi[9]);
            g(&mut v, 1, 6, 11, 12, mi[10], mi[11]);
            g(&mut v, 2, 7, 8, 13, mi[12], mi[13]);
            g(&mut v, 3, 4, 9, 14, mi[14], mi[15]);
        }};
    }
    g_round!(
        m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8], m[9], m[10], m[11], m[12], m[13],
        m[14], m[15]
    );
    g_round!(
        m[14], m[10], m[4], m[8], m[9], m[15], m[13], m[6], m[1], m[12], m[0], m[2], m[11], m[7],
        m[5], m[3]
    );
    g_round!(
        m[11], m[8], m[12], m[0], m[5], m[2], m[15], m[13], m[10], m[14], m[3], m[6], m[7], m[1],
        m[9], m[4]
    );
    g_round!(
        m[7], m[9], m[3], m[1], m[13], m[12], m[11], m[14], m[2], m[6], m[5], m[10], m[4], m[0],
        m[15], m[8]
    );
    g_round!(
        m[9], m[0], m[5], m[7], m[2], m[4], m[10], m[15], m[14], m[1], m[11], m[12], m[6], m[8],
        m[3], m[13]
    );
    g_round!(
        m[2], m[12], m[6], m[10], m[0], m[11], m[8], m[3], m[4], m[13], m[7], m[5], m[15], m[14],
        m[1], m[9]
    );
    g_round!(
        m[12], m[5], m[1], m[15], m[14], m[13], m[4], m[10], m[0], m[7], m[6], m[3], m[9], m[2],
        m[8], m[11]
    );
    g_round!(
        m[13], m[11], m[7], m[14], m[12], m[1], m[3], m[9], m[5], m[0], m[15], m[4], m[8], m[6],
        m[2], m[10]
    );
    g_round!(
        m[6], m[15], m[14], m[9], m[11], m[3], m[0], m[8], m[12], m[2], m[13], m[7], m[1], m[4],
        m[10], m[5]
    );
    g_round!(
        m[10], m[2], m[8], m[4], m[7], m[6], m[1], m[5], m[15], m[11], m[9], m[14], m[3], m[12],
        m[13], m[0]
    );
    g_round!(
        m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8], m[9], m[10], m[11], m[12], m[13],
        m[14], m[15]
    );
    g_round!(
        m[14], m[10], m[4], m[8], m[9], m[15], m[13], m[6], m[1], m[12], m[0], m[2], m[11], m[7],
        m[5], m[3]
    );

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// Compute an unkeyed BLAKE2b digest of `digest_size` bytes (1..=64).
///
/// # Panics
///
/// Panics if `digest_size` is zero or greater than 64.
fn blake2b_into(data: &[u8], out: &mut [u8]) {
    let digest_size = out.len();
    assert!(
        (1..=64).contains(&digest_size),
        "BLAKE2b digest size must be between 1 and 64 bytes, got {digest_size}"
    );

    let mut h = IV;
    // Parameter block: digest length, key length (0), fanout (1), depth (1).
    h[0] ^= 0x0101_0000 ^ (digest_size as u64);

    if data.is_empty() {
        let block = [0u8; 128];
        compress(&mut h, &block, 0, true);
    } else {
        let mut offset = 0usize;
        let mut counter: u128 = 0;
        while offset + 128 < data.len() {
            let mut block = [0u8; 128];
            block.copy_from_slice(&data[offset..offset + 128]);
            counter += 128;
            compress(&mut h, &block, counter, false);
            offset += 128;
        }
        let remaining = &data[offset..];
        let mut block = [0u8; 128];
        block[..remaining.len()].copy_from_slice(remaining);
        counter += remaining.len() as u128;
        compress(&mut h, &block, counter, true);
    }

    let mut full = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        full[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    out.copy_from_slice(&full[..digest_size]);
}

/// Compute the full 64-byte (512-bit) BLAKE2b digest of `data`.
pub fn blake2b512(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    blake2b_into(data, &mut out);
    out
}

/// Compute an 8-byte BLAKE2b digest of `data` as a little-endian `u64`.
///
/// This matches Python's
/// `int.from_bytes(hashlib.blake2b(data, digest_size=8).digest(), "little")`.
pub fn blake2b64(data: &[u8]) -> u64 {
    let mut out = [0u8; 8];
    blake2b_into(data, &mut out);
    u64::from_le_bytes(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_python_blake2b_digest_size_8() {
        let cases: &[(&str, u64)] = &[
            ("", 13_020_603_013_274_838_756),
            ("a", 3_405_396_810_240_292_928),
            ("abc", 6_455_300_059_550_759_896),
            ("hola", 16_728_039_123_551_951_328),
            ("niño año pingüino", 16_275_378_738_205_109_683),
        ];
        for (input, expected) in cases {
            assert_eq!(blake2b64(input.as_bytes()), *expected, "input={input:?}");
        }
    }

    #[test]
    fn handles_multiple_blocks() {
        // Inputs around block boundaries (128 bytes) verify the counter and
        // final-block handling.
        assert_eq!(blake2b64(&vec![b'x'; 128]), 154_496_675_747_142_800);
        assert_eq!(blake2b64(&vec![b'y'; 129]), 16_573_620_046_408_606_076);
        assert_eq!(blake2b64(&vec![b'z'; 257]), 14_019_575_052_273_043_687);
    }

    #[test]
    fn full_digest_has_rfc_length() {
        let d = blake2b512(b"abc");
        assert_eq!(d.len(), 64);
        assert_eq!(d[..8], [0xba, 0x80, 0xa5, 0x3f, 0x98, 0x1c, 0x4d, 0x0d]);
    }
}
