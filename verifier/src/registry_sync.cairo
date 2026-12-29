//! The registry-sync encoding: hashes, wire parsing and the node table.
//!
//! Implements `docs/registry-sync.md` of molpha-verifier, sections 1 to 5. The Rust reference is
//! `src/registry_sync.rs` there, and `RegistrySyncLib.sol` is the EVM port; all three run the same
//! vectors (`tests/registry_vectors.cairo`).

use core::integer::u128_byte_reverse;
use core::keccak::keccak_u256s_be_inputs;
use crate::byte_utils::{
    append_u256_be, append_u32_be, append_u64_be, append_u8_be, keccak_bytes, read_be, read_u256_be,
};
use crate::constants::{MIN_SIGNATURES_FLOOR, NODE_SLOTS, PROVIDER_LOG_PREFIX, REGISTRY_ROOT_PREFIX};
use crate::interface::PublicKey;

/// `u32 version ‖ u64 published_at ‖ u8 min_signatures ‖ u8 write_count`, then the writes.
const PREIMAGE_HEADER_SIZE: u32 = 14;
/// `u8 slot ‖ x ‖ y`.
const WRITE_SIZE: u32 = 65;

/// `u8 1 ‖ u32 key_id ‖ u64 active_from ‖ u32 member_id ‖ x ‖ y`.
const ADD_ENTRY_SIZE: u32 = 81;
/// `u8 2 ‖ u32 key_id ‖ u64 revoked_at`.
const REVOKE_ENTRY_SIZE: u32 = 13;

// ---- Hashes ----

/// What the first version with a root uses as its previous root. The string is hashed as is.
pub fn registry_anchor(program_id: u256) -> u256 {
    let mut buf: ByteArray = "MOLPHA_REGISTRY_ANCHOR_V1";
    append_u256_be(ref buf, program_id);
    keccak_bytes(@buf)
}

/// The provider log's root before its first entry.
pub fn provider_log_anchor(program_id: u256) -> u256 {
    let mut buf: ByteArray = "MOLPHA_PROVIDER_ANCHOR_V1";
    append_u256_be(ref buf, program_id);
    keccak_bytes(@buf)
}

pub fn registry_root(
    previous_root: u256, version: u32, published_at: u64, min_signatures: u8, node_keys_hash: u256,
) -> u256 {
    let mut buf: ByteArray = "";
    append_u256_be(ref buf, REGISTRY_ROOT_PREFIX());
    append_u256_be(ref buf, previous_root);
    append_u32_be(ref buf, version);
    append_u64_be(ref buf, published_at);
    append_u8_be(ref buf, min_signatures);
    append_u256_be(ref buf, node_keys_hash);
    keccak_bytes(@buf)
}

pub fn provider_log_root(previous_root: u256, entry: @ByteArray) -> u256 {
    let mut buf: ByteArray = "";
    append_u256_be(ref buf, PROVIDER_LOG_PREFIX());
    append_u256_be(ref buf, previous_root);
    buf.append(entry);
    keccak_bytes(@buf)
}

/// keccak256 over all 64 slots, 4,096 bytes. `table` must hold all 64.
pub fn node_keys_hash(mut table: Span<PublicKey>) -> u256 {
    let mut words: Array<u256> = array![];
    while let Option::Some(key) = table.pop_front() {
        words.append(*key.x);
        words.append(*key.y);
    }
    // Little-endian digest, reversed like `keccak_bytes`.
    let le = keccak_u256s_be_inputs(words.span());
    u256 { high: u128_byte_reverse(le.low), low: u128_byte_reverse(le.high) }
}

// ---- Rules ----

/// Node signers a mirror with `live_nodes` live nodes needs for a batch: `2f + 1` with
/// `f = (live_nodes - 1) / 3`, at least 3 and at most 18. Only for `live_nodes >= 3`; with fewer no
/// batch can be accepted.
pub fn sync_floor(live_nodes: u32) -> u32 {
    let floor = 2 * ((live_nodes - 1) / 3) + 1;
    if floor < 3 {
        3
    } else if floor > 18 {
        18
    } else {
        floor
    }
}

// ---- Node table ----

pub fn is_empty(key: PublicKey) -> bool {
    key.x == 0 && key.y == 0
}

/// Slots up to the last live one, and live slots.
pub fn count_nodes(mut table: Span<PublicKey>) -> (u32, u32) {
    let mut slot: u32 = 0;
    let mut slot_count: u32 = 0;
    let mut live_nodes: u32 = 0;
    while let Option::Some(key) = table.pop_front() {
        slot += 1;
        if !is_empty(*key) {
            slot_count = slot;
            live_nodes += 1;
        }
    }
    (slot_count, live_nodes)
}

/// `table` with `writes` applied. The writes are in slot order.
pub fn apply_writes(
    mut table: Span<PublicKey>, mut writes: Span<(u32, PublicKey)>,
) -> Array<PublicKey> {
    let mut result: Array<PublicKey> = array![];
    let mut slot: u32 = 0;
    let mut next = writes.pop_front();
    while let Option::Some(old) = table.pop_front() {
        match next {
            Option::Some(write) => {
                let (at, key) = *write;
                if at == slot {
                    result.append(key);
                    next = writes.pop_front();
                } else {
                    result.append(*old);
                }
            },
            Option::None => { result.append(*old); },
        }
        slot += 1;
    }
    result
}

// ---- Wire formats ----

/// One version of the registry, as a batch carries it.
#[derive(Drop)]
pub struct Preimage {
    pub version: u32,
    pub published_at: u64,
    pub min_signatures: u8,
    /// Slot and new key, in slot order. An empty key removes the node.
    pub writes: Array<(u32, PublicKey)>,
}

/// Parses the preimage of the version after `current_version` and checks everything section 2
/// requires of it. `table` is the node table of `current_version`, all 64 slots.
pub fn parse_preimage(
    bytes: @ByteArray,
    table: Span<PublicKey>,
    current_version: u32,
    current_published_at: u64,
    current_min_signatures: u8,
) -> Preimage {
    assert(bytes.len() >= PREIMAGE_HEADER_SIZE, 'MalformedPreimage');
    let write_count: u32 = bytes.at(13).unwrap().into();
    assert(bytes.len() == PREIMAGE_HEADER_SIZE + write_count * WRITE_SIZE, 'MalformedPreimage');

    let version: u32 = read_be(bytes, 0, 4).try_into().unwrap();
    // Widened, so the last version of all has no successor instead of an overflow.
    let next_version: u64 = current_version.into() + 1;
    assert(version.into() == next_version, 'VersionNotNext');
    let published_at: u64 = read_be(bytes, 4, 8).try_into().unwrap();
    assert(published_at >= current_published_at, 'PublishedAtDecreased');
    let min_signatures: u8 = bytes.at(12).unwrap();
    assert(min_signatures >= MIN_SIGNATURES_FLOOR, 'MinSignaturesTooLow');
    assert(write_count != 0 || min_signatures != current_min_signatures, 'EmptyVersion');

    let mut writes: Array<(u32, PublicKey)> = array![];
    let mut next_slot: u32 = 0; // the lowest slot the next write may name
    let mut at: u32 = PREIMAGE_HEADER_SIZE;
    while at < bytes.len() {
        let slot: u32 = bytes.at(at).unwrap().into();
        assert(slot >= next_slot, 'WritesNotOrdered');
        assert(slot < NODE_SLOTS, 'SlotOutOfRange');
        next_slot = slot + 1;
        let key = PublicKey { x: read_u256_be(bytes, at + 1), y: read_u256_be(bytes, at + 33) };
        assert(key != *table.at(slot), 'WriteWithoutChange');
        writes.append((slot, key));
        at += WRITE_SIZE;
    }
    Preimage { version, published_at, min_signatures, writes }
}

/// One provider log entry.
#[derive(Drop, Copy)]
pub enum ProviderEntry {
    /// Key id, active from, member id, key.
    Add: (u32, u64, u32, PublicKey),
    /// Key id, revoked at.
    Revoke: (u32, u64),
}

pub fn parse_entry(bytes: @ByteArray) -> ProviderEntry {
    assert(bytes.len() >= REVOKE_ENTRY_SIZE, 'MalformedEntry');
    let op = bytes.at(0).unwrap();
    let key_id: u32 = read_be(bytes, 1, 4).try_into().unwrap();
    let time: u64 = read_be(bytes, 5, 8).try_into().unwrap();
    if op == 1 {
        assert(bytes.len() == ADD_ENTRY_SIZE, 'MalformedEntry');
        let member_id: u32 = read_be(bytes, 13, 4).try_into().unwrap();
        let key = PublicKey { x: read_u256_be(bytes, 17), y: read_u256_be(bytes, 49) };
        ProviderEntry::Add((key_id, time, member_id, key))
    } else {
        assert(op == 2 && bytes.len() == REVOKE_ENTRY_SIZE, 'MalformedEntry');
        ProviderEntry::Revoke((key_id, time))
    }
}
