//! Hash map and set backed by a single non-generic open-addressed index.
//!
//! Monomorphizing `std::collections::HashMap` (hashbrown) across dozens of
//! `(K, V)` pairs duplicates table allocation, probing, and rehashing code.
//! Keeping the slot/hash index non-generic compiles those paths once while
//! preserving O(1) lookup, randomized `RandomState` hashing, and dense entry
//! iteration.

use std::borrow::Borrow;
use std::hash::{Hash, Hasher};
use std::sync::OnceLock;

/// Process-wide SipHash-1-3 key seeded once from OS entropy. Sharing one key
/// across maps avoids storing 16-byte `RandomState` per map and drops
/// `std::hash::random` while preserving HashDoS resistance.
fn hash_seed() -> [u64; 2] {
    static KEY: OnceLock<[u64; 2]> = OnceLock::new();
    *KEY.get_or_init(|| {
        let mut bytes = [0u8; 16];
        if crate::secret::fill_bytes(&mut bytes).is_err() {
            let addr = (&bytes as *const [u8; 16] as usize) as u64;
            bytes[..8].copy_from_slice(&addr.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
            bytes[8..].copy_from_slice(&addr.rotate_left(17).to_le_bytes());
        }
        [
            u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            u64::from_le_bytes(bytes[8..].try_into().unwrap()),
        ]
    })
}

struct Sip13 {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    buf: u64,
    buf_len: usize,
    total: usize,
}

impl Sip13 {
    #[inline(never)]
    fn new() -> Self {
        let [k0, k1] = hash_seed();
        Self {
            v0: k0 ^ 0x736f_6d65_7073_6575,
            v1: k1 ^ 0x646f_7261_6e64_6f6d,
            v2: k0 ^ 0x6c79_6765_6e65_7261,
            v3: k1 ^ 0x7465_6462_7974_6573,
            buf: 0,
            buf_len: 0,
            total: 0,
        }
    }

    #[inline(never)]
    fn round(&mut self) {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(13) ^ self.v0;
        self.v0 = self.v0.rotate_left(32);
        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(16) ^ self.v2;
        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(21) ^ self.v0;
        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(17) ^ self.v2;
        self.v2 = self.v2.rotate_left(32);
    }

    fn absorb(&mut self, m: u64) {
        self.v3 ^= m;
        self.round();
        self.v0 ^= m;
    }

    #[inline(never)]
    fn finish32(mut self) -> u32 {
        let b = ((self.total as u64) << 56) | self.buf;
        self.absorb(b);
        self.v2 ^= 0xff;
        self.round();
        self.round();
        self.round();
        (self.v0 ^ self.v1 ^ self.v2 ^ self.v3) as u32
    }
}

impl Hasher for Sip13 {
    #[inline(never)]
    fn write(&mut self, bytes: &[u8]) {
        self.total = self.total.wrapping_add(bytes.len());
        for &byte in bytes {
            self.buf |= u64::from(byte) << (self.buf_len * 8);
            self.buf_len += 1;
            if self.buf_len == 8 {
                let m = self.buf;
                self.buf = 0;
                self.buf_len = 0;
                self.absorb(m);
            }
        }
    }

    fn finish(&self) -> u64 {
        unreachable!("use finish32")
    }
}

#[derive(Clone, Default)]
struct Index {
    slots: Vec<u32>, // entry index + 1; 0 is empty
    hashes: Vec<u32>,
}

impl Index {
    #[inline(never)]
    fn find(&self, h: u32, eq: &mut dyn FnMut(usize) -> bool) -> Option<usize> {
        if self.slots.is_empty() {
            return None;
        }
        let m = self.slots.len() - 1;
        let mut i = h as usize & m;
        loop {
            let e = self.slots[i];
            if e == 0 {
                return None;
            }
            let e = e as usize - 1;
            if self.hashes[e] == h && eq(e) {
                return Some(e);
            }
            i = (i + 1) & m;
        }
    }

    fn place(&mut self, h: u32, e: usize) {
        let m = self.slots.len() - 1;
        let mut i = h as usize & m;
        while self.slots[i] != 0 {
            i = (i + 1) & m;
        }
        self.slots[i] = e as u32 + 1;
    }

    #[inline(never)]
    fn rebuild(&mut self, cap: usize) {
        self.slots.clear();
        self.slots.resize(cap, 0);
        for e in 0..self.hashes.len() {
            self.place(self.hashes[e], e);
        }
    }

    #[inline(never)]
    fn push(&mut self, h: u32) {
        self.hashes.push(h);
        let n = self.hashes.len();
        if n * 4 > self.slots.len() * 3 {
            self.rebuild((n * 2).next_power_of_two().max(8));
        } else {
            self.place(h, n - 1);
        }
    }

    fn slot_of(&self, e: usize) -> usize {
        let m = self.slots.len() - 1;
        let mut i = self.hashes[e] as usize & m;
        while self.slots[i] as usize != e + 1 {
            i = (i + 1) & m;
        }
        i
    }

    #[inline(never)]
    fn swap_remove(&mut self, e: usize) {
        let m = self.slots.len() - 1;
        let mut hole = self.slot_of(e);
        let last = self.hashes.len() - 1;
        if last != e {
            let s = self.slot_of(last);
            self.slots[s] = e as u32 + 1;
        }
        let mut i = hole;
        self.slots[hole] = 0;
        self.hashes.swap_remove(e);
        loop {
            i = (i + 1) & m;
            let x = self.slots[i];
            if x == 0 {
                break;
            }
            let home = self.hashes[x as usize - 1] as usize & m;
            if (i.wrapping_sub(home) & m) >= (i.wrapping_sub(hole) & m) {
                self.slots[hole] = x;
                self.slots[i] = 0;
                hole = i;
            }
        }
    }

    fn clear(&mut self) {
        self.slots.clear();
        self.hashes.clear();
    }
}

#[derive(Clone)]
pub struct HashMap<K, V> {
    x: Index,
    e: Vec<(K, V)>,
}

impl<K, V> Default for HashMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> HashMap<K, V> {
    pub const fn new() -> Self {
        Self {
            x: Index {
                slots: Vec::new(),
                hashes: Vec::new(),
            },
            e: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.e.len()
    }

    pub fn is_empty(&self) -> bool {
        self.e.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> + Clone {
        self.e.iter().map(|(k, v)| (k, v))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        self.e.iter_mut().map(|(k, v)| (&*k, v))
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> + Clone {
        self.e.iter().map(|e| &e.0)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> + Clone {
        self.e.iter().map(|e| &e.1)
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.e.iter_mut().map(|e| &mut e.1)
    }

    pub fn into_values(self) -> impl Iterator<Item = V> {
        self.e.into_iter().map(|e| e.1)
    }

    pub fn clear(&mut self) {
        self.x.clear();
        self.e.clear();
    }

    pub fn drain(&mut self) -> std::vec::IntoIter<(K, V)> {
        self.x.clear();
        std::mem::take(&mut self.e).into_iter()
    }
}

impl<K: Hash + Eq, V> HashMap<K, V> {
    fn hash_key<Q: Hash + ?Sized>(k: &Q) -> u32 {
        let mut h = Sip13::new();
        k.hash(&mut h);
        h.finish32()
    }

    fn at_hashed<Q: Eq + ?Sized>(&self, h: u32, k: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
    {
        if self.e.is_empty() {
            return None;
        }
        self.x.find(h, &mut |i| self.e[i].0.borrow() == k)
    }

    fn at<Q: Hash + Eq + ?Sized>(&self, k: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
    {
        if self.e.is_empty() {
            return None;
        }
        self.at_hashed(Self::hash_key(k), k)
    }

    pub fn get<Q: Hash + Eq + ?Sized>(&self, k: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        self.at(k).map(|i| &self.e[i].1)
    }

    pub fn get_mut<Q: Hash + Eq + ?Sized>(&mut self, k: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        self.at(k).map(|i| &mut self.e[i].1)
    }

    pub fn contains_key<Q: Hash + Eq + ?Sized>(&self, k: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.at(k).is_some()
    }

    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        let h = Self::hash_key(&k);
        if let Some(i) = self.at_hashed(h, &k) {
            return Some(std::mem::replace(&mut self.e[i].1, v));
        }
        self.x.push(h);
        self.e.push((k, v));
        None
    }

    pub fn remove<Q: Hash + Eq + ?Sized>(&mut self, k: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let i = self.at(k)?;
        self.x.swap_remove(i);
        Some(self.e.swap_remove(i).1)
    }

    pub fn retain(&mut self, mut f: impl FnMut(&K, &mut V) -> bool) {
        let mut i = 0;
        while i < self.e.len() {
            let (k, v) = &mut self.e[i];
            if f(k, v) {
                i += 1;
            } else {
                self.x.swap_remove(i);
                self.e.swap_remove(i);
            }
        }
    }

    pub fn extract_if(
        &mut self,
        mut f: impl FnMut(&K, &mut V) -> bool,
    ) -> std::vec::IntoIter<(K, V)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.e.len() {
            let (k, v) = &mut self.e[i];
            if f(k, v) {
                self.x.swap_remove(i);
                out.push(self.e.swap_remove(i));
            } else {
                i += 1;
            }
        }
        out.into_iter()
    }

    pub fn entry(&mut self, k: K) -> Entry<'_, K, V> {
        let h = Self::hash_key(&k);
        match self.at_hashed(h, &k) {
            Some(i) => Entry::Occupied(OccupiedEntry(self, i)),
            None => Entry::Vacant(VacantEntry(self, k, h)),
        }
    }
}

pub enum Entry<'a, K, V> {
    Occupied(OccupiedEntry<'a, K, V>),
    Vacant(VacantEntry<'a, K, V>),
}

pub struct OccupiedEntry<'a, K, V>(&'a mut HashMap<K, V>, usize);
pub struct VacantEntry<'a, K, V>(&'a mut HashMap<K, V>, K, u32);

impl<'a, K, V> OccupiedEntry<'a, K, V> {
    pub fn get(&self) -> &V {
        &self.0.e[self.1].1
    }

    pub fn get_mut(&mut self) -> &mut V {
        &mut self.0.e[self.1].1
    }

    pub fn into_mut(self) -> &'a mut V {
        &mut self.0.e[self.1].1
    }

    pub fn insert(&mut self, v: V) -> V {
        std::mem::replace(self.get_mut(), v)
    }

    pub fn remove(self) -> V {
        self.0.x.swap_remove(self.1);
        self.0.e.swap_remove(self.1).1
    }
}

impl<'a, K: Hash + Eq, V> VacantEntry<'a, K, V> {
    pub fn insert(self, v: V) -> &'a mut V {
        self.0.x.push(self.2);
        self.0.e.push((self.1, v));
        &mut self.0.e.last_mut().expect("entry was just pushed").1
    }
}

impl<'a, K: Hash + Eq, V> Entry<'a, K, V> {
    pub fn or_insert(self, v: V) -> &'a mut V {
        match self {
            Entry::Occupied(o) => o.into_mut(),
            Entry::Vacant(e) => e.insert(v),
        }
    }

    pub fn or_insert_with(self, f: impl FnOnce() -> V) -> &'a mut V {
        match self {
            Entry::Occupied(o) => o.into_mut(),
            Entry::Vacant(e) => e.insert(f()),
        }
    }

    pub fn or_default(self) -> &'a mut V
    where
        V: Default,
    {
        self.or_insert_with(V::default)
    }
}

impl<K: Hash + Eq, V> FromIterator<(K, V)> for HashMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(i: I) -> Self {
        let mut m = Self::new();
        for (k, v) in i {
            m.insert(k, v);
        }
        m
    }
}

impl<K, V> IntoIterator for HashMap<K, V> {
    type Item = (K, V);
    type IntoIter = std::vec::IntoIter<(K, V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.e.into_iter()
    }
}

impl<'a, K, V> IntoIterator for &'a HashMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = std::iter::Map<std::slice::Iter<'a, (K, V)>, fn(&'a (K, V)) -> (&'a K, &'a V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.e.iter().map(|e| (&e.0, &e.1))
    }
}

impl<K: Hash + Eq, V: PartialEq> PartialEq for HashMap<K, V> {
    fn eq(&self, o: &Self) -> bool {
        self.len() == o.len() && self.iter().all(|(k, v)| o.get(k) == Some(v))
    }
}

impl<K: Hash + Eq, V: Eq> Eq for HashMap<K, V> {}

impl<K, V> std::fmt::Debug for HashMap<K, V> {
    fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Ok(())
    }
}

impl<K: Hash + Eq + Borrow<Q>, Q: Hash + Eq + ?Sized, V> std::ops::Index<&Q> for HashMap<K, V> {
    type Output = V;

    fn index(&self, k: &Q) -> &V {
        self.get(k).expect("no entry found for key")
    }
}

impl<K: Hash + Eq, V> Extend<(K, V)> for HashMap<K, V> {
    fn extend<I: IntoIterator<Item = (K, V)>>(&mut self, i: I) {
        for (k, v) in i {
            self.insert(k, v);
        }
    }
}

#[derive(Clone, Debug)]
pub struct HashSet<K>(HashMap<K, ()>);

impl<K> Default for HashSet<K> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

impl<K> HashSet<K> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &K> + Clone {
        self.0.keys()
    }
}

impl<K: Hash + Eq> HashSet<K> {
    pub fn insert(&mut self, k: K) -> bool {
        self.0.insert(k, ()).is_none()
    }

    pub fn contains<Q: Hash + Eq + ?Sized>(&self, k: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.0.contains_key(k)
    }

    pub fn remove<Q: Hash + Eq + ?Sized>(&mut self, k: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.0.remove(k).is_some()
    }
}

impl<K: Hash + Eq> FromIterator<K> for HashSet<K> {
    fn from_iter<I: IntoIterator<Item = K>>(i: I) -> Self {
        let mut m = Self::new();
        for k in i {
            m.insert(k);
        }
        m
    }
}

impl<K: Hash + Eq, const N: usize> From<[K; N]> for HashSet<K> {
    fn from(a: [K; N]) -> Self {
        a.into_iter().collect()
    }
}

impl<K: Hash + Eq> Extend<K> for HashSet<K> {
    fn extend<I: IntoIterator<Item = K>>(&mut self, i: I) {
        for k in i {
            self.insert(k);
        }
    }
}

#[cfg(test)]
impl<K: Hash + Eq> HashSet<K> {
    pub fn is_disjoint(&self, o: &Self) -> bool {
        self.iter().all(|k| !o.contains(k))
    }
}

#[cfg(test)]
mod tests {
    use super::{Entry, HashMap};

    #[test]
    fn matches_std_map_under_churn() {
        let mut a = HashMap::new();
        let mut b = std::collections::HashMap::new();
        let mut r = 1u32;
        for step in 0..200_000u32 {
            r ^= r << 13;
            r ^= r >> 17;
            r ^= r << 5;
            let k = r % 700;
            match r >> 29 {
                0..=3 => assert_eq!(a.insert(k, step), b.insert(k, step)),
                4..=6 => assert_eq!(a.remove(&k), b.remove(&k)),
                _ => assert_eq!(a.get(&k), b.get(&k)),
            }
            if step % 20_000 == 0 {
                a.retain(|k, _| k % 3 != 0);
                b.retain(|k, _| k % 3 != 0);
            }
            assert_eq!(a.len(), b.len());
        }
        assert!(b.iter().all(|(k, v)| a.get(k) == Some(v)));
    }

    #[test]
    fn entry_and_extract_if_match_std() {
        let mut a = HashMap::new();
        for i in 0..100u32 {
            *a.entry(i).or_insert(0) += i;
        }
        for i in 0..100u32 {
            if let Entry::Occupied(mut o) = a.entry(i) {
                *o.get_mut() += 1;
            }
        }
        let mut extracted: Vec<_> = a.extract_if(|k, _| k % 2 == 0).collect();
        extracted.sort_by_key(|(k, _)| *k);
        assert_eq!(extracted.len(), 50);
        assert_eq!(a.len(), 50);
        for i in 0..100u32 {
            if i % 2 == 0 {
                assert_eq!(a.get(&i), None);
            } else {
                assert_eq!(a.get(&i), Some(&(i + 1)));
            }
        }
    }
}
