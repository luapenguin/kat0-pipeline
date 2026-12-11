// SPDX-License-Identifier: AGPL-3.0-only

//! Minimal zero-dependency RFC 6234 SHA-256 digest helper used for deterministic sharding,
//! collision-safe matrix identifiers, and CSP hashes.

use std::fmt::Write as _;

use zeroize::Zeroize as _;

const INITIAL_HASH: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const ROUND_CONSTANTS: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Incremental streaming SHA-256 hasher (RFC 6234, zero external dependencies).
#[derive(Clone, Debug)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a new streaming SHA-256 hasher.
    pub fn new() -> Self {
        Self {
            state: INITIAL_HASH,
            buffer: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Feeds `data` into the streaming hasher.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let need = self.buffer.len().saturating_sub(self.buf_len);
            if data.len() < need {
                if let Some(dst) = self.buffer.get_mut(self.buf_len..self.buf_len + data.len()) {
                    dst.copy_from_slice(data);
                    self.buf_len += data.len();
                }
                return;
            }
            if let (Some(dst), Some((head, tail))) = (
                self.buffer.get_mut(self.buf_len..),
                data.split_at_checked(need),
            ) {
                dst.copy_from_slice(head);
                let block = self.buffer;
                compress(&mut self.state, &block);
                self.buf_len = 0;
                data = tail;
            }
        }

        let (blocks, remainder) = data.as_chunks::<64>();
        for block in blocks {
            compress(&mut self.state, block);
        }
        if !remainder.is_empty()
            && let Some(dst) = self.buffer.get_mut(..remainder.len())
        {
            dst.copy_from_slice(remainder);
            self.buf_len = remainder.len();
        }
    }

    /// Finalizes the streaming hasher and returns the 32-byte SHA-256 digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        let mut tail = [0u8; 128];
        if let (Some(dst), Some(src)) = (
            tail.get_mut(..self.buf_len),
            self.buffer.get(..self.buf_len),
        ) {
            dst.copy_from_slice(src);
        }
        if let Some(marker) = tail.get_mut(self.buf_len) {
            *marker = 0x80;
        }
        let padded_len = if self.buf_len < 56 { 64 } else { 128 };
        if let Some(len_slot) = tail.get_mut(padded_len - 8..padded_len) {
            len_slot.copy_from_slice(&bit_len.to_be_bytes());
        }
        if let Some(padded) = tail.get(..padded_len) {
            for block in padded.as_chunks::<64>().0 {
                compress(&mut self.state, block);
            }
        }
        let mut out = [0u8; 32];
        for (slot, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *slot = word.to_be_bytes();
        }
        out
    }
}

/// Computes the 32-byte SHA-256 digest of `data`.
pub fn digest(data: &[u8]) -> [u8; 32] {
    let mut state = INITIAL_HASH;
    let bit_len = (data.len() as u64).wrapping_mul(8);

    let (blocks, remainder) = data.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }

    let mut tail = [0u8; 128];
    if let Some(dst) = tail.get_mut(..remainder.len()) {
        dst.copy_from_slice(remainder);
    }
    if let Some(marker) = tail.get_mut(remainder.len()) {
        *marker = 0x80;
    }
    let padded_len = if remainder.len() < 56 { 64 } else { 128 };
    if let Some(len_slot) = tail.get_mut(padded_len - 8..padded_len) {
        len_slot.copy_from_slice(&bit_len.to_be_bytes());
    }
    if let Some(padded) = tail.get(..padded_len) {
        for block in padded.as_chunks::<64>().0 {
            compress(&mut state, block);
        }
    }

    let mut out = [0u8; 32];
    for (slot, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *slot = word.to_be_bytes();
    }
    out
}

/// Returns the first `byte_count` bytes (`<= 32`) of the SHA-256 digest formatted as lowercase hex.
pub fn hex_prefix(data: &[u8], byte_count: usize) -> String {
    let hash = digest(data);
    let len = byte_count.min(hash.len());
    let mut out = String::with_capacity(len * 2);
    for &byte in hash.iter().take(len) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Computes RFC 2104 HMAC-SHA256 over `data` with `key`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = digest(key);
        if let Some(dst) = key_block.get_mut(..32) {
            dst.copy_from_slice(&hashed);
        }
    } else if let Some(dst) = key_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for ((ip, op), &kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
        *ip ^= kb;
        *op ^= kb;
    }

    let mut inner_input = Vec::with_capacity(64 + data.len());
    inner_input.extend_from_slice(&ipad);
    inner_input.extend_from_slice(data);
    let mut inner_hash = digest(&inner_input);

    let mut outer_input = [0u8; 96];
    let (outer_pad, outer_hash) = outer_input.split_at_mut(64);
    outer_pad.copy_from_slice(&opad);
    outer_hash.copy_from_slice(&inner_hash);
    let result = digest(&outer_input);

    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner_input.zeroize();
    inner_hash.zeroize();
    outer_input.zeroize();
    result
}

/// Derives a 32-byte key using RFC 2898 PBKDF2-HMAC-SHA256 (`iterations >= 1`).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let rounds = iterations.max(1);
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..rounds {
        u = hmac_sha256(password, &u);
        for (acc, byte) in out.iter_mut().zip(u.iter()) {
            *acc ^= *byte;
        }
    }
    salt_block.zeroize();
    u.zeroize();
    out
}

/// Constant-time byte-slice equality comparison (returns `false` when lengths differ).
pub fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (slot, bytes) in w.iter_mut().take(16).zip(block.as_chunks::<4>().0) {
        *slot = u32::from_be_bytes(*bytes);
    }
    for i in 16..64 {
        let w15 = w.get(i - 15).copied().unwrap_or(0);
        let w2 = w.get(i - 2).copied().unwrap_or(0);
        let w16 = w.get(i - 16).copied().unwrap_or(0);
        let w7 = w.get(i - 7).copied().unwrap_or(0);
        let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        if let Some(slot) = w.get_mut(i) {
            *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
        }
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (&k, &wi) in ROUND_CONSTANTS.iter().zip(w.iter()) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(k)
            .wrapping_add(wi);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    for (slot, delta) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *slot = slot.wrapping_add(delta);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_nist_fips_180_4_vectors() {
        assert_eq!(
            hex_prefix(b"", 32),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_prefix(b"abc", 32),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_prefix(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                32
            ),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn matches_rfc_4231_hmac_and_rfc_6070_pbkdf2_vectors() {
        fn to_hex(bytes: &[u8]) -> String {
            let mut s = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                let _ = write!(s, "{b:02x}");
            }
            s
        }

        // RFC 4231 Test Case 2 ("Jefe" / "what do ya want for nothing?")
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            to_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 6070 / RFC 7914 PBKDF2-HMAC-SHA256 vector ("password", "salt", c = 1, dkLen = 32)
        let dk1 = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            to_hex(&dk1),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );

        // c = 2
        let dk2 = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        assert_eq!(
            to_hex(&dk2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        assert!(ct_eq(&dk1, &dk1));
        assert!(!ct_eq(&dk1, &dk2));
        assert!(!ct_eq(&dk1[..16], &dk1));

        // Streaming Sha256 matches one-shot digest across arbitrary chunk boundaries.
        let payload = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq-extra-payload-for-multi-block-streaming-sha256";
        for chunk_size in [1usize, 7, 55, 56, 63, 64, 65] {
            let mut hasher = Sha256::new();
            for chunk in payload.chunks(chunk_size) {
                hasher.update(chunk);
            }
            assert_eq!(hasher.finalize(), digest(payload));
        }
    }
}
