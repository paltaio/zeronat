//! Compact, zero-dependency cryptographic primitives for cold paths:
//! SHA-256, SHA-512, constant-time X25519 (RFC 7748), and strict RFC 8032
//! Ed25519 sign/verify sharing one Curve25519 field arithmetic implementation.

mod curve25519;
mod sha2;

pub use curve25519::{
    ed25519_public_key, ed25519_sign, ed25519_verify_strict, x25519, X25519_BASEPOINT_BYTES,
};
pub use sha2::{sha256, sha512, Sha256};
