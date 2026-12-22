//! Constant-time X25519 (RFC 7748) and strict Ed25519 (RFC 8032 / ZIP-215
//! small-order rejection) sharing one radix-2^16 Curve25519 field arithmetic
//! implementation, following TweetNaCl.

use std::hint::black_box;

use crate::sha2::sha512;

/// X25519 generator u-coordinate (9, little-endian).
pub const X25519_BASEPOINT_BYTES: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

type Gf = [i64; 16];

const GF0: Gf = [0; 16];
const GF1: Gf = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

const D: Gf = [
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7,
    0xfe73, 0x2b6f, 0x6cee, 0x5203,
];
const D2: Gf = [
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e,
    0xfce7, 0x56df, 0xd9dc, 0x2406,
];
const BX: Gf = [
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
    0x53fe, 0xcd6e, 0x36d3, 0x2169,
];
const BY: Gf = [
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666,
];
const SQRT_M1: Gf = [
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d,
    0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];

const L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

#[inline(never)]
fn car25519(o: &mut Gf) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

#[inline(never)]
fn sel25519(p: &mut Gf, q: &mut Gf, b: i64) {
    let c = !black_box(b.wrapping_sub(1));
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

#[inline(never)]
fn add(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

#[inline(never)]
fn sub(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

#[inline(never)]
fn mul(a: &Gf, b: &Gf) -> Gf {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn sq(a: &Gf) -> Gf {
    mul(a, a)
}

fn inv25519(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = sq(&c);
        if a != 2 && a != 4 {
            c = mul(&c, i);
        }
    }
    c
}

fn pow2523(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=250).rev() {
        c = sq(&c);
        if a != 1 {
            c = mul(&c, i);
        }
    }
    c
}

fn unpack25519(n: &[u8; 32]) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = i64::from(n[2 * i]) + (i64::from(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
    o
}

#[inline(never)]
fn pack25519(n: &Gf) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    for _ in 0..2 {
        let mut m = [0i64; 16];
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    o
}

fn neq25519(a: &Gf, b: &Gf) -> bool {
    pack25519(a) != pack25519(b)
}

fn par25519(a: &Gf) -> u8 {
    pack25519(a)[0] & 1
}

/// RFC 7748 X25519 scalar multiplication.
#[inline(never)]
pub fn x25519(scalar: [u8; 32], point: [u8; 32]) -> [u8; 32] {
    let mut z = scalar;
    z[0] &= 248;
    z[31] = (z[31] & 127) | 64;

    let x = unpack25519(&point);
    let mut a = GF1;
    let mut b = x;
    let mut c = GF0;
    let mut d = GF1;

    const A24: Gf = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    for i in (0..=254).rev() {
        let r = i64::from((z[i >> 3] >> (i & 7)) & 1);
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
        let e = add(&a, &c);
        a = sub(&a, &c);
        c = add(&b, &d);
        b = sub(&b, &d);
        d = sq(&e);
        let f = sq(&a);
        a = mul(&c, &a);
        c = mul(&b, &e);
        let e = add(&a, &c);
        a = sub(&a, &c);
        b = sq(&a);
        c = sub(&d, &f);
        a = mul(&c, &A24);
        a = add(&a, &d);
        c = mul(&c, &a);
        a = mul(&d, &f);
        d = mul(&b, &x);
        b = sq(&e);
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
    }

    pack25519(&mul(&a, &inv25519(&c)))
}

type Point = [Gf; 4];

fn basepoint() -> Point {
    [BX, BY, GF1, mul(&BX, &BY)]
}

#[inline(never)]
fn point_add(p: &mut Point, q: &Point) {
    let a = mul(&sub(&p[1], &p[0]), &sub(&q[1], &q[0]));
    let b = mul(&add(&p[0], &p[1]), &add(&q[0], &q[1]));
    let c = mul(&mul(&p[3], &q[3]), &D2);
    let d = mul(&p[2], &q[2]);
    let d = add(&d, &d);
    let e = sub(&b, &a);
    let f = sub(&d, &c);
    let g = add(&d, &c);
    let h = add(&b, &a);
    p[0] = mul(&e, &f);
    p[1] = mul(&h, &g);
    p[2] = mul(&g, &f);
    p[3] = mul(&e, &h);
}

fn cswap(p: &mut Point, q: &mut Point, b: i64) {
    for i in 0..4 {
        sel25519(&mut p[i], &mut q[i], b);
    }
}

#[inline(never)]
fn scalarmult(q_in: &Point, s: &[u8; 32]) -> Point {
    let mut p: Point = [GF0, GF1, GF1, GF0];
    let mut q = *q_in;
    for i in (0..=255).rev() {
        let b = i64::from((s[i >> 3] >> (i & 7)) & 1);
        cswap(&mut p, &mut q, b);
        point_add(&mut q, &p);
        let p_copy = p;
        point_add(&mut p, &p_copy);
        cswap(&mut p, &mut q, b);
    }
    p
}

fn scalarmult_base(s: &[u8; 32]) -> Point {
    scalarmult(&basepoint(), s)
}

#[inline(never)]
fn pack_point(p: &Point) -> [u8; 32] {
    let zi = inv25519(&p[2]);
    let tx = mul(&p[0], &zi);
    let ty = mul(&p[1], &zi);
    let mut r = pack25519(&ty);
    r[31] ^= par25519(&tx) << 7;
    r
}

fn is_canonical_field(s: &[u8; 32]) -> bool {
    let top = s[31] & 0x7f;
    !(top == 0x7f && s[1..31] == [0xff; 30] && s[0] >= 0xed)
}

fn is_canonical_scalar(s: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if s[i] != L[i] {
            return s[i] < L[i];
        }
    }
    false
}

/// Strictly decode an Edwards point: reject non-canonical y >= p, off-curve
/// coordinates, non-canonical negative zero x, and any small-order point
/// (matching `ed25519-dalek::VerifyingKey::verify_strict`).
#[inline(never)]
fn unpack_strict(s: &[u8; 32]) -> Option<Point> {
    if !is_canonical_field(s) {
        return None;
    }
    let y = unpack25519(s);
    let y2 = sq(&y);
    let num = sub(&y2, &GF1);
    let den = add(&mul(&y2, &D), &GF1);
    let den2 = sq(&den);
    let den4 = sq(&den2);
    let den6 = mul(&den4, &den2);
    let den3 = mul(&den2, &den);
    let mut x = mul(&mul(&num, &den3), &pow2523(&mul(&mul(&den6, &num), &den)));
    if neq25519(&mul(&den, &sq(&x)), &num) {
        x = mul(&x, &SQRT_M1);
        if neq25519(&mul(&den, &sq(&x)), &num) {
            return None;
        }
    }
    let x_bytes = pack25519(&x);
    let sign_bit = s[31] >> 7;
    if x_bytes == [0u8; 32] && sign_bit == 1 {
        return None;
    }
    if (x_bytes[0] & 1) != sign_bit {
        x = sub(&GF0, &x);
    }
    let p = [x, y, GF1, mul(&x, &y)];
    // Reject all small-order points: [8]P == identity iff order divides 8.
    let mut p8 = p;
    for _ in 0..3 {
        let c = p8;
        point_add(&mut p8, &c);
    }
    let mut id = [0u8; 32];
    id[0] = 1;
    if pack_point(&p8) == id {
        return None;
    }
    Some(p)
}

#[inline(never)]
fn mod_l(x: &mut [i64; 64]) -> [u8; 32] {
    for i in (32..64).rev() {
        let mut carry = 0i64;
        for j in (i - 32)..(i - 12) {
            x[j] += carry - 16 * x[i] * i64::from(L[j - (i - 32)]);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    let mut carry = 0i64;
    for j in 0..32 {
        x[j] += carry - (x[31] >> 4) * i64::from(L[j]);
        carry = x[j] >> 8;
        x[j] &= 0xff;
    }
    for j in 0..32 {
        x[j] -= carry * i64::from(L[j]);
    }
    let mut r = [0u8; 32];
    for i in 0..32 {
        x[i + 1] += x[i] >> 8;
        r[i] = (x[i] & 0xff) as u8;
    }
    r
}

fn reduce_mod_l(h: &[u8; 64]) -> [u8; 32] {
    let mut x = [0i64; 64];
    for i in 0..64 {
        x[i] = i64::from(h[i]);
    }
    mod_l(&mut x)
}

fn clamp_ed25519(h: &[u8; 64]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 63;
    a[31] |= 64;
    a
}

/// Derive the 32-byte Ed25519 public key from a 32-byte seed.
#[inline(never)]
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let h = sha512(&[seed]);
    let a = clamp_ed25519(&h);
    pack_point(&scalarmult_base(&a))
}

/// Produce a deterministic RFC 8032 Ed25519 signature over `msg`.
#[inline(never)]
pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let d = sha512(&[seed]);
    let a = clamp_ed25519(&d);
    let pk = pack_point(&scalarmult_base(&a));

    let r = reduce_mod_l(&sha512(&[&d[32..64], msg]));
    let r_enc = pack_point(&scalarmult_base(&r));
    let k = reduce_mod_l(&sha512(&[&r_enc, &pk, msg]));

    let mut x = [0i64; 64];
    for i in 0..32 {
        x[i] = i64::from(r[i]);
    }
    for i in 0..32 {
        for j in 0..32 {
            x[i + j] += i64::from(k[i]) * i64::from(a[j]);
        }
    }
    let s = mod_l(&mut x);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_enc);
    sig[32..].copy_from_slice(&s);
    sig
}

/// Strict RFC 8032 Ed25519 verification matching `ed25519-dalek::verify_strict`:
/// rejects non-canonical encodings, small-order public keys or `R` points,
/// `S >= L`, and uncofactored equation mismatches (`[S]B != R + [k]A`).
#[inline(never)]
pub fn ed25519_verify_strict(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let r_bytes: [u8; 32] = sig[..32].try_into().unwrap();
    let s_bytes: [u8; 32] = sig[32..].try_into().unwrap();
    if !is_canonical_scalar(&s_bytes) {
        return false;
    }
    let Some(a_pt) = unpack_strict(pubkey) else {
        return false;
    };
    let Some(r_pt) = unpack_strict(&r_bytes) else {
        return false;
    };
    let k = reduce_mod_l(&sha512(&[&r_bytes, pubkey, msg]));
    let lhs = pack_point(&scalarmult_base(&s_bytes));
    let mut rhs = scalarmult(&a_pt, &k);
    point_add(&mut rhs, &r_pt);
    lhs == pack_point(&rhs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

    fn decode_hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    fn decode32(s: &str) -> [u8; 32] {
        decode_hex(s).try_into().unwrap()
    }

    #[test]
    fn rfc7748_x25519_vectors_and_dalek_parity() {
        let alice_sk = decode32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pk = decode32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_sk = decode32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pk = decode32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = decode32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(x25519(alice_sk, X25519_BASEPOINT_BYTES), alice_pk);
        assert_eq!(x25519(bob_sk, X25519_BASEPOINT_BYTES), bob_pk);
        assert_eq!(x25519(alice_sk, bob_pk), shared);
        assert_eq!(x25519(bob_sk, alice_pk), shared);

        let mut s = 0x1234_5678_9abc_def0u64;
        let mut next32 = || {
            let mut out = [0u8; 32];
            for chunk in out.as_chunks_mut::<8>().0 {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                *chunk = s.to_le_bytes();
            }
            out
        };
        for _ in 0..100 {
            let sk = next32();
            let pt = next32();
            assert_eq!(x25519(sk, pt), x25519_dalek::x25519(sk, pt));
        }
    }

    #[test]
    fn rfc8032_ed25519_vectors_and_dalek_parity() {
        // RFC 8032 section 7.1 test vector 1 (empty message).
        let seed1 = decode32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let pk1 = decode32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig1: [u8; 64] = decode_hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .try_into()
        .unwrap();
        assert_eq!(ed25519_public_key(&seed1), pk1);
        assert_eq!(ed25519_sign(&seed1, b""), sig1);
        assert!(ed25519_verify_strict(&pk1, b"", &sig1));

        // Differential parity against ed25519-dalek across 50 random keys & messages.
        let mut s = 0xfeed_face_cafe_beefu64;
        let mut next_bytes = |n: usize| {
            let mut out = vec![0u8; n];
            for b in &mut out {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                *b = s as u8;
            }
            out
        };
        for i in 0..50 {
            let seed: [u8; 32] = next_bytes(32).try_into().unwrap();
            let msg = next_bytes(i * 19);
            let dalek_sk = SigningKey::from_bytes(&seed);
            let dalek_pk = dalek_sk.verifying_key().to_bytes();
            let dalek_sig = dalek_sk.sign(&msg).to_bytes();

            assert_eq!(ed25519_public_key(&seed), dalek_pk);
            assert_eq!(ed25519_sign(&seed, &msg), dalek_sig);
            assert!(ed25519_verify_strict(&dalek_pk, &msg, &dalek_sig));

            // Flipping a signature bit must fail both.
            let mut bad_sig = dalek_sig;
            bad_sig[i % 64] ^= 1;
            assert!(!ed25519_verify_strict(&dalek_pk, &msg, &bad_sig));
            assert!(VerifyingKey::from_bytes(&dalek_pk)
                .unwrap()
                .verify_strict(&msg, &Signature::from_bytes(&bad_sig))
                .is_err());
        }
    }

    #[test]
    fn ed25519_verify_strict_rejects_small_order_and_non_canonical() {
        let seed = [7u8; 32];
        let pk = ed25519_public_key(&seed);
        let msg = b"strict check";
        let sig = ed25519_sign(&seed, msg);
        assert!(ed25519_verify_strict(&pk, msg, &sig));

        // Non-canonical S >= L (add L to S) must be rejected.
        let mut s_plus_l = sig;
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = u16::from(s_plus_l[32 + i]) + u16::from(L[i]) + carry;
            s_plus_l[32 + i] = sum as u8;
            carry = sum >> 8;
        }
        assert!(!ed25519_verify_strict(&pk, msg, &s_plus_l));

        // All 8 small-order Edwards points must be rejected as pk or R.
        let small_order = [
            decode32("0100000000000000000000000000000000000000000000000000000000000000"),
            decode32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            decode32("0000000000000000000000000000000000000000000000000000000000000000"),
            decode32("0000000000000000000000000000000000000000000000000000000000000080"),
            decode32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
            decode32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
            decode32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
            decode32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
        ];
        for pt in small_order {
            let mut fake_sig = [0u8; 64];
            fake_sig[..32].copy_from_slice(&pt);
            assert!(!ed25519_verify_strict(&pt, msg, &fake_sig));
            assert!(!ed25519_verify_strict(&pk, msg, &fake_sig));
        }

        // Non-canonical y >= p (y = p = 2^255 - 19).
        let non_canon_y =
            decode32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        let mut bad_r = sig;
        bad_r[..32].copy_from_slice(&non_canon_y);
        assert!(!ed25519_verify_strict(&non_canon_y, msg, &sig));
        assert!(!ed25519_verify_strict(&pk, msg, &bad_r));
    }
}
