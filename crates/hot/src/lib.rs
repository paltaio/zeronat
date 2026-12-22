//! Non-generic hot-path wrappers compiled at `opt-level = 3` so release builds
//! keep full AEAD and KCP throughput while the rest of the binary compiles for
//! size (`opt-level = "z"`).

use std::io::Write;

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, Tag};
use kcp::Kcp;
pub use kcp::{get_conv, set_conv, KCP_OVERHEAD};

fn aead_nonce(n: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&n.to_le_bytes());
    Nonce::from(nonce)
}

#[inline(never)]
pub fn aead_seal(key: &[u8; 32], n: u64, ad: &[u8], buf: &mut [u8]) -> [u8; 16] {
    ChaCha20Poly1305::new(key.into())
        .encrypt_in_place_detached(&aead_nonce(n), ad, buf)
        .expect("chacha20poly1305 encrypt is infallible for valid sizes")
        .into()
}

#[inline(never)]
pub fn aead_open(key: &[u8; 32], n: u64, ad: &[u8], body: &mut [u8], tag: &[u8; 16]) -> bool {
    ChaCha20Poly1305::new(key.into())
        .decrypt_in_place_detached(&aead_nonce(n), ad, body, &Tag::from(*tag))
        .is_ok()
}

/// Concrete KCP session compiled at `opt-level = 3`.
pub struct HotKcp(Kcp<Box<dyn Write + Send>>);

impl HotKcp {
    #[inline(never)]
    pub fn new(conv: u32, writer: Box<dyn Write + Send>, window: u16, mtu: usize) -> Self {
        let mut k = Kcp::new(conv, writer);
        k.set_nodelay(true, 10, 2, true);
        k.set_wndsize(window, window);
        let _ = k.set_mtu(mtu);
        Self(k)
    }

    #[inline(never)]
    pub fn update(&mut self, current: u32) -> bool {
        self.0.update(current).is_ok()
    }

    #[inline(never)]
    pub fn recv(&mut self, buf: &mut [u8]) -> Option<usize> {
        self.0.recv(buf).ok()
    }

    #[inline(never)]
    pub fn wait_snd(&self) -> usize {
        self.0.wait_snd()
    }

    #[inline(never)]
    pub fn check(&self, current: u32) -> u32 {
        self.0.check(current)
    }

    #[inline(never)]
    pub fn input(&mut self, buf: &[u8]) {
        let _ = self.0.input(buf);
    }

    #[inline(never)]
    pub fn send(&mut self, buf: &[u8]) {
        let _ = self.0.send(buf);
    }
}
