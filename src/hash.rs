//! BLAKE2s and HMAC-BLAKE2s, sized for the handful of cold call sites that
//! use them: key derivation, handshake transcripts, announce proofs and
//! admission cookies.

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

/// A BLAKE2s hash in progress, optionally keyed, with an output length of
/// 1 to 32 bytes.
pub struct Blake2s {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    len: usize,
}

impl Blake2s {
    pub fn new(outlen: usize, key: &[u8]) -> Self {
        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ outlen as u32;
        let mut s = Blake2s {
            h,
            t: 0,
            buf: [0; 64],
            len: 0,
        };
        if !key.is_empty() {
            s.buf[..key.len()].copy_from_slice(key);
            s.len = 64;
        }
        s
    }

    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.len == 64 {
                self.t += 64;
                compress(&mut self.h, &self.buf, self.t, false);
                self.len = 0;
            }
            let n = data.len().min(64 - self.len);
            self.buf[self.len..self.len + n].copy_from_slice(&data[..n]);
            self.len += n;
            data = &data[n..];
        }
    }

    /// The final state; the digest is its first `outlen` bytes.
    pub fn finalize(mut self) -> [u8; 32] {
        self.t += self.len as u64;
        self.buf[self.len..].fill(0);
        compress(&mut self.h, &self.buf, self.t, true);
        let mut out = [0u8; 32];
        for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.h) {
            *o = w.to_le_bytes();
        }
        out
    }
}

#[inline(never)]
fn compress(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    let mut m = [0u32; 16];
    for (w, b) in m.iter_mut().zip(block.as_chunks::<4>().0) {
        *w = u32::from_le_bytes(*b);
    }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t as u32;
    v[13] ^= (t >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    static SIGMA: [u64; 10] = [
        0xFEDC_BA98_7654_3210,
        0x357B_20C1_6DF9_84AE,
        0x4917_63EA_DF25_0C8B,
        0x8F04_A562_EBCD_1397,
        0xD386_CB1E_FA42_7509,
        0x91EF_57D4_38B0_A6C2,
        0xB829_3670_A4DE_F15C,
        0xA268_4F05_931C_E7BD,
        0x5A41_7D2C_803B_9EF6,
        0x0DC3_E9BF_5167_482A,
    ];
    static QUADS: [[u8; 4]; 8] = [
        [0, 4, 8, 12],
        [1, 5, 9, 13],
        [2, 6, 10, 14],
        [3, 7, 11, 15],
        [0, 5, 10, 15],
        [1, 6, 11, 12],
        [2, 7, 8, 13],
        [3, 4, 9, 14],
    ];
    for mut s in SIGMA {
        for q in &QUADS {
            let [a, b, c, d] = q.map(|x| x as usize & 15);
            for (r1, r2) in [(16, 12), (8, 7)] {
                v[a] = v[a].wrapping_add(v[b]).wrapping_add(m[s as usize & 15]);
                s >>= 4;
                v[d] = (v[d] ^ v[a]).rotate_right(r1);
                v[c] = v[c].wrapping_add(v[d]);
                v[b] = (v[b] ^ v[c]).rotate_right(r2);
            }
        }
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// BLAKE2s-256 over the concatenation of `parts`.
pub fn blake2s(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s::new(32, &[]);
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

/// HMAC-BLAKE2s over the concatenation of `parts`.
pub fn hmac_blake2s(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let hashed;
    let key = if key.len() > 64 {
        hashed = blake2s(&[key]);
        &hashed[..]
    } else {
        key
    };
    let mut pad = [0x36u8; 64];
    for (p, k) in pad.iter_mut().zip(key) {
        *p ^= k;
    }
    let mut inner = Blake2s::new(32, &[]);
    inner.update(&pad);
    for p in parts {
        inner.update(p);
    }
    let inner = inner.finalize();
    for p in pad.iter_mut() {
        *p ^= 0x36 ^ 0x5c;
    }
    blake2s(&[&pad, &inner])
}

/// Whether `a` and `b` are equal, in time that depends on their length alone.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= std::hint::black_box(x ^ y);
    }
    acc == 0
}

fn pad_and_feed(parts: &[&[u8]], big_endian_len: bool, mut block_fn: impl FnMut(&[u8; 64])) {
    let mut buf = [0u8; 64];
    let mut len = 0usize;
    let mut total = 0u64;
    for &p in parts {
        total += p.len() as u64;
        let mut s = p;
        while !s.is_empty() {
            let n = s.len().min(64 - len);
            buf[len..len + n].copy_from_slice(&s[..n]);
            len += n;
            s = &s[n..];
            if len == 64 {
                block_fn(&buf);
                len = 0;
            }
        }
    }
    buf[len] = 0x80;
    len += 1;
    if len > 56 {
        buf[len..].fill(0);
        block_fn(&buf);
        len = 0;
    }
    buf[len..56].fill(0);
    let bits = total.wrapping_mul(8);
    buf[56..64].copy_from_slice(&if big_endian_len {
        bits.to_be_bytes()
    } else {
        bits.to_le_bytes()
    });
    block_fn(&buf);
}

/// MD5 (RFC 1321) over the concatenation of `parts`. Used only for CHAP-MD5.
#[inline(never)]
pub fn md5(parts: &[&[u8]]) -> [u8; 16] {
    static K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];
    static S: [[u32; 4]; 4] = [
        [7, 12, 17, 22],
        [5, 9, 14, 20],
        [4, 11, 16, 23],
        [6, 10, 15, 21],
    ];
    let mut h = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    pad_and_feed(parts, false, |block| {
        let mut m = [0u32; 16];
        for (w, b) in m.iter_mut().zip(block.as_chunks::<4>().0) {
            *w = u32::from_le_bytes(*b);
        }
        let [mut a, mut b, mut c, mut d] = h;
        for (i, &k) in K.iter().enumerate() {
            let (f, g) = match i >> 4 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) & 15),
                2 => (b ^ c ^ d, (3 * i + 5) & 15),
                _ => (c ^ (b | !d), (7 * i) & 15),
            };
            let s = S[i >> 4][i & 3];
            let next_b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(k)
                    .wrapping_add(m[g])
                    .rotate_left(s),
            );
            a = d;
            d = c;
            c = b;
            b = next_b;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d]) {
            *x = x.wrapping_add(y);
        }
    });
    let mut out = [0u8; 16];
    for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *o = w.to_le_bytes();
    }
    out
}

/// SHA-1 (RFC 3174) over the concatenation of `parts`. Used only for BEP44 keys.
#[cfg(feature = "dht")]
#[inline(never)]
pub fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    let mut h = [
        0x6745_2301u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    pad_and_feed(parts, true, |block| {
        let mut w = [0u32; 16];
        for (dst, b) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(*b);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for i in 0..80usize {
            let wi = if i < 16 {
                w[i]
            } else {
                let v = (w[(i + 13) & 15] ^ w[(i + 8) & 15] ^ w[(i + 2) & 15] ^ w[i & 15])
                    .rotate_left(1);
                w[i & 15] = v;
                v
            };
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5a82_7999u32),
                1 => (b ^ c ^ d, 0x6ed9_eba1),
                2 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    });
    let mut out = [0u8; 20];
    for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *o = w.to_be_bytes();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use blake2::digest::Mac;
    use blake2::Digest;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Deterministic pseudo-random bytes for the equivalence tests.
    fn junk(seed: u32, len: usize) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9E37_79B9) | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect()
    }

    #[test]
    fn blake2s_rfc7693_vector() {
        assert_eq!(
            hex(&blake2s(&[b"abc"])),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }

    #[test]
    fn blake2s_matches_the_crate_across_lengths_and_keys() {
        for len in (0..200).chain([255, 256, 257, 1000, 4096]) {
            let data = junk(len as u32, len);
            assert_eq!(
                blake2s(&[&data]),
                <[u8; 32]>::from(blake2::Blake2s256::digest(&data)),
                "len {len}"
            );
            let split = len / 3;
            assert_eq!(
                blake2s(&[&data[..split], &data[split..]]),
                blake2s(&[&data]),
                "split {len}"
            );
            let key = junk(len as u32 + 7, 32);
            let mut mac =
                <blake2::Blake2sMac<blake2::digest::consts::U16> as Mac>::new_from_slice(&key)
                    .unwrap();
            mac.update(&data);
            let want: [u8; 16] = mac.finalize().into_bytes().into();
            let mut h = Blake2s::new(16, &key);
            h.update(&data);
            assert_eq!(h.finalize()[..16], want, "keyed {len}");
        }
    }

    #[test]
    fn hmac_matches_the_crate() {
        for (klen, len) in [
            (0, 0),
            (1, 1),
            (32, 0),
            (32, 33),
            (63, 100),
            (64, 64),
            (65, 5),
            (200, 300),
        ] {
            let key = junk(klen as u32, klen);
            let data = junk(len as u32 + 99, len);
            let mut mac =
                <hmac::SimpleHmac<blake2::Blake2s256> as Mac>::new_from_slice(&key).unwrap();
            mac.update(&data);
            let want: [u8; 32] = mac.finalize().into_bytes().into();
            assert_eq!(hmac_blake2s(&key, &[&data]), want, "key {klen} data {len}");
            let split = len / 2;
            assert_eq!(hmac_blake2s(&key, &[&data[..split], &data[split..]]), want);
        }
    }

    #[test]
    fn ct_eq_compares_whole_slices() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn md5_rfc1321_vectors() {
        assert_eq!(hex(&md5(&[])), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(&[b"abc"])), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(&md5(&[
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                b"abcdefghijklmnopqrstuvwxyz0123456789"
            ])),
            "d174ab98d277d9f5a5611c2c9f419d9f"
        );
        // 56-byte input forces a second padding block.
        assert_eq!(
            hex(&md5(&[
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            ])),
            "8215ef0796a20bcaaae116d3876c664a"
        );
    }

    #[cfg(feature = "dht")]
    #[test]
    fn sha1_rfc3174_vectors() {
        assert_eq!(hex(&sha1(&[])), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(&[b"abc"])),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(&[
                b"abcdbcdecdefdefgefghfghighijhijk",
                b"ijkljklmklmnlmnomnopnopq"
            ])),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }
}
