//! Process-wide key for `FiveTuple::conn_hash`, set once in `main`.
//!
//! The key is random and lives only in this process's memory, so `conn_hash`
//! values join rows within one run and cannot be reversed afterwards.
use std::sync::OnceLock;

use iris_core::conntrack::conn_id::{ConnHashKey, FiveTuple};

static KEY: OnceLock<ConnHashKey> = OnceLock::new();

/// Draws the key. Panics if the RNG cannot be read or on a second call.
pub fn init() {
    let key = ConnHashKey::random().expect("reading /dev/urandom for the conn_hash key");
    KEY.set(key).expect("conn_hash key set once");
}

#[inline]
pub fn conn_hash(ft: &FiveTuple) -> u64 {
    ft.conn_hash(KEY.get().expect("conn_hash_key::init not called"))
}
