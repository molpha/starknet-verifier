//! The vectors in `tests/data`, written by `scripts/gen_fixtures.mjs`. Never edit those by hand:
//! regenerating is how a cross-VM change reaches these tests.

use snforge_std::fs::{FileTrait, read_txt};
use verifier::interface::{Attestation, InitialRegistry, MirrorConfig, PublicKey};

/// Reads one file as a `T`, to its last line.
pub fn load<T, +Serde<T>, +Drop<T>>(path: ByteArray) -> T {
    let felts = read_txt(@FileTrait::new(path));
    let mut span = felts.span();
    let value = Serde::<T>::deserialize(ref span).expect('data does not match its type');
    assert(span.is_empty(), 'data has more than its type');
    value
}

#[derive(Drop, Serde)]
pub struct Version {
    pub version: u32,
    pub published_at: u64,
    pub min_signatures: u8,
    pub previous_root: u256,
    pub node_keys_hash: u256,
    pub root: u256,
    pub preimage: ByteArray,
    pub node_keys: Array<PublicKey>,
}

#[derive(Drop, Serde)]
pub struct LogLine {
    pub entry: ByteArray,
    pub root: u256,
}

/// A preimage or a log entry that must be refused on top of `at`: a version, or a log length.
#[derive(Drop, Serde)]
pub struct Reject {
    pub name: felt252,
    pub at: u32,
    pub bytes: ByteArray,
    pub reason: felt252,
}

#[derive(Drop, Serde)]
pub struct Batch {
    pub name: felt252,
    pub version: u32,
    /// 0 for none.
    pub successor_published_at: u64,
    pub log_entries: u32,
    pub clock: u64,
    pub max_age: u64,
    pub attestation: Attestation,
    /// `'ok'`, or the rule that refuses it in the Rust reference.
    pub outcome: felt252,
    pub items: Array<ByteArray>,
}

#[derive(Drop, Serde)]
pub struct Window {
    pub name: felt252,
    pub timestamp: u64,
    pub published_at: u64,
    pub successor_published_at: u64,
    pub accepted: bool,
}

#[derive(Drop, Serde)]
pub struct ProviderKey {
    pub key_id: u32,
    pub member_id: u32,
    pub key: PublicKey,
    pub active_from: u64,
    pub revoked_at: u64,
}

#[derive(Drop, Serde)]
pub struct ProviderRegistry {
    pub version: u32,
    pub slot_count: u32,
    pub node_keys: Array<PublicKey>,
}

#[derive(Drop, Serde)]
pub struct ProviderCase {
    pub name: felt252,
    pub registry: u32,
    pub attestation: Attestation,
    pub provider_id: u32,
    pub verify: felt252,
    pub provenance: felt252,
}

#[derive(Drop, Serde)]
pub struct GoldenCase {
    pub attestation: Attestation,
    pub message_hash: u256,
    pub code: u8,
}

/// The EVM verifier's `attestation.json`.
#[derive(Drop, Serde)]
pub struct Golden {
    pub registry: InitialRegistry,
    pub entries: Array<ByteArray>,
    pub cases: Array<GoldenCase>,
}

/// The dev program's registry as `scripts/mirror-state.mjs` read it from Solana.
#[derive(Drop, Serde)]
pub struct Devnet {
    pub config: MirrorConfig,
    pub registry: InitialRegistry,
    pub entries: Array<ByteArray>,
    pub root: u256,
    pub provider_log_root: u256,
}
