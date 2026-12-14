//! Stable 64-bit string hashing.
//!
//! Only BLAKE2b is supported in this std-only port. The Python implementation
//! optionally supports xxHash when the `xxhash` package is installed, but the
//! two hashers produce different values and xxHash is not bundled here.

use std::hash::{BuildHasherDefault, Hasher};

use crate::blake2b::blake2b64;

/// Hash raw bytes with BLAKE2b (8-byte digest, interpreted little-endian).
pub fn hash64_bytes(data: &[u8]) -> u64 {
    blake2b64(data)
}

/// Hash a UTF-8 string to a `u64` matching Python's `hash64(text, "blake2b")`.
pub fn hash64(text: &str) -> u64 {
    hash64_bytes(text.as_bytes())
}

/// Fast deterministic non-cryptographic hasher for internal hash sets/maps.
///
/// Used only for membership/counting maps whose iteration order never affects
/// output ordering (reports and tie-breaking use sorted/insertion-ordered
/// structures). Equality checks still use the full key, so collisions cannot
/// change results.
#[derive(Default, Clone, Copy)]
pub(crate) struct FxHasher {
    hash: u64,
}

const FX_K: u64 = 0x517c_c1b7_2722_0a95;

impl FxHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FX_K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            let word = u64::from_le_bytes(chunk.try_into().unwrap());
            self.add(word);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut buf = [0u8; 8];
            buf[..rem.len()].copy_from_slice(rem);
            self.add(u64::from_le_bytes(buf));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(i as u64);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add(i as u64);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
}

pub(crate) type FastBuildHasher = BuildHasherDefault<FxHasher>;
pub(crate) type FastSet<T> = std::collections::HashSet<T, FastBuildHasher>;
pub(crate) type FastMap<K, V> = std::collections::HashMap<K, V, FastBuildHasher>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash64_matches_reference_values() {
        assert_eq!(hash64("niño año pingüino"), 16_275_378_738_205_109_683);
        assert_eq!(hash64("hola"), 16_728_039_123_551_951_328);
        assert_eq!(hash64(""), 13_020_603_013_274_838_756);
    }
}
