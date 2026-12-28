//! Keys, signatures and deployments for the tests.

use core::integer::u512_safe_div_rem_by_u256;
use core::num::traits::WideMul;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, map_entry_address,
    start_cheat_block_timestamp_global, store,
};
use starknet::ContractAddress;
use starknet::storage_access::StorePacking;
use verifier::byte_utils::{
    append_u256_be, append_u32_be, append_u64_be, append_u8_be, keccak_bytes,
};
use verifier::constants::{CURVE_ORDER_Q, MESSAGE_PREFIX};
use verifier::interface::{
    Attestation, AttestationPayload, IRegistryMirrorDispatcher, IRegistryMirrorDispatcherTrait,
    IRegistryMirrorSafeDispatcher, IVerifierDispatcher, IVerifierDispatcherTrait, InitialRegistry,
    MirrorConfig, PublicKey, SchnorrSignature,
};
use verifier::verifier::Verifier::{RegistryEntry, RegistryEntryPacking};
use verifier::{registry_sync, schnorr, secp256k1_utils as ec};

/// When the test registry was published, in seconds.
pub const BASE_TIME: u64 = 1_700_000_000;
pub const SOURCE: u256 = 0x5150;
pub const VALUE: u256 = 42;
pub const REGISTRY_SOURCE: u256 = 0x1111;
pub const PROVIDER_LOG_SOURCE: u256 = 0x2222;
/// Provider key 1 is the Molpha signer's, key 2 is provider 7's.
pub const MOLPHA_KEY: u32 = 1;
pub const PROVIDER_KEY: u32 = 2;
pub const PROVIDER_ID: u32 = 7;

// ---- Keys ----

/// The same keys as `testSecret` in the Rust and Solidity tests.
pub fn test_secret(n: u32) -> u256 {
    let mut buf: ByteArray = "MOLPHA_VERIFIER_TEST_KEY";
    append_u256_be(ref buf, n.into());
    keccak_bytes(@buf) % (CURVE_ORDER_Q() - 1) + 1
}

pub fn node_secret(slot: u32) -> u256 {
    test_secret(slot + 1)
}

pub fn provider_secret(key_id: u32) -> u256 {
    test_secret(200 + key_id)
}

pub fn public_key(secret: u256) -> PublicKey {
    let (x, y) = ec::coords(ec::mul(ec::generator(), secret));
    PublicKey { x, y }
}

pub fn addmod(a: u256, b: u256) -> u256 {
    let q = CURVE_ORDER_Q();
    if a < q - b {
        a + b
    } else {
        a - (q - b)
    }
}

fn mulmod(a: u256, b: u256) -> u256 {
    let (_, r) = u512_safe_div_rem_by_u256(a.wide_mul(b), CURVE_ORDER_Q().try_into().unwrap());
    r
}

/// The sum of the secrets of nodes `node_bitmap` and provider key `key_id`.
pub fn aggregate_secret(node_bitmap: u64, key_id: u32) -> u256 {
    let mut secret: u256 = if key_id == 0 {
        0
    } else {
        provider_secret(key_id)
    };
    let mut bits = node_bitmap;
    let mut slot: u32 = 0;
    while bits != 0 {
        if bits % 2 == 1 {
            secret = addmod(secret, node_secret(slot));
        }
        bits = bits / 2;
        slot += 1;
    }
    secret
}

// ---- Signatures ----

/// The signed message, written here apart from the contract.
pub fn message(payload: AttestationPayload, node_bitmap: u64, key_id: u32) -> u256 {
    let mut buf: ByteArray = "";
    append_u256_be(ref buf, MESSAGE_PREFIX());
    append_u256_be(ref buf, payload.value);
    append_u256_be(ref buf, payload.source_id);
    append_u32_be(ref buf, payload.registry_version);
    append_u8_be(ref buf, payload.signatures_required);
    append_u64_be(ref buf, payload.timestamp);
    append_u64_be(ref buf, node_bitmap);
    append_u32_be(ref buf, key_id);
    assert(buf.len() == 121, 'message is not 121 bytes');
    keccak_bytes(@buf)
}

/// Signs `payload` with `secret`, whatever keys the bitmap names.
pub fn attest_with(
    payload: AttestationPayload, node_bitmap: u64, key_id: u32, secret: u256,
) -> Attestation {
    let digest = message(payload, node_bitmap, key_id);
    let key = public_key(secret);
    let parity: u8 = (key.y.low % 2).try_into().unwrap();

    let mut buf: ByteArray = "TEST_NONCE";
    append_u256_be(ref buf, digest);
    append_u256_be(ref buf, secret);
    let nonce = keccak_bytes(@buf) % (CURVE_ORDER_Q() - 1) + 1;
    let commitment = ec::eth_address(ec::mul(ec::generator(), nonce));
    let e = schnorr::challenge(key.x, parity, digest, commitment);
    let signature = addmod(nonce, mulmod(e, secret));
    Attestation {
        payload,
        signature: SchnorrSignature { signature, commitment, node_bitmap, provider_key_id: key_id },
    }
}

/// Signs `payload` with the test keys of nodes `node_bitmap` and provider key `key_id`.
pub fn attest(payload: AttestationPayload, node_bitmap: u64, key_id: u32) -> Attestation {
    attest_with(payload, node_bitmap, key_id, aggregate_secret(node_bitmap, key_id))
}

/// A payload of version 1 at `BASE_TIME`.
pub fn payload(signatures_required: u8) -> AttestationPayload {
    AttestationPayload {
        value: VALUE,
        source_id: SOURCE,
        registry_version: 1,
        signatures_required,
        timestamp: BASE_TIME * 1000,
    }
}

pub fn round(signatures_required: u8, node_bitmap: u64, key_id: u32) -> Attestation {
    attest(payload(signatures_required), node_bitmap, key_id)
}

// ---- Deployments ----

pub fn config() -> MirrorConfig {
    MirrorConfig {
        program_id: 0xabcd,
        registry_source_id: REGISTRY_SOURCE,
        provider_log_source_id: PROVIDER_LOG_SOURCE,
        max_age: 3600,
    }
}

/// Version 1, published at `BASE_TIME`, with `test_secret(1..=nodes)`.
pub fn registry(nodes: u32) -> InitialRegistry {
    let mut node_keys: Array<PublicKey> = array![];
    while node_keys.len() < nodes {
        node_keys.append(public_key(node_secret(node_keys.len())));
    }
    InitialRegistry {
        version: 1, previous_root: 0, published_at: BASE_TIME, min_signatures: 3, node_keys,
    }
}

pub fn add_entry(key_id: u32, active_from: u64, member_id: u32, key: PublicKey) -> ByteArray {
    let mut entry: ByteArray = "";
    entry.append_byte(1);
    append_u32_be(ref entry, key_id);
    append_u64_be(ref entry, active_from);
    append_u32_be(ref entry, member_id);
    append_u256_be(ref entry, key.x);
    append_u256_be(ref entry, key.y);
    entry
}

pub fn revoke_entry(key_id: u32, revoked_at: u64) -> ByteArray {
    let mut entry: ByteArray = "";
    entry.append_byte(2);
    append_u32_be(ref entry, key_id);
    append_u64_be(ref entry, revoked_at);
    entry
}

/// The Molpha signer's key 1 and provider 7's key 2, both active from `BASE_TIME`.
pub fn entries() -> Array<ByteArray> {
    array![
        add_entry(MOLPHA_KEY, BASE_TIME, 0, public_key(provider_secret(MOLPHA_KEY))),
        add_entry(PROVIDER_KEY, BASE_TIME, PROVIDER_ID, public_key(provider_secret(PROVIDER_KEY))),
    ]
}

/// The constructor's panic data when it refuses.
pub fn try_deploy(
    config: MirrorConfig, registry: @InitialRegistry, entries: @Array<ByteArray>,
) -> Result<ContractAddress, Array<felt252>> {
    let contract = declare("Verifier").unwrap().contract_class();
    let mut calldata: Array<felt252> = array![];
    config.serialize(ref calldata);
    registry.serialize(ref calldata);
    entries.serialize(ref calldata);
    match contract.deploy(@calldata) {
        Result::Ok((address, _)) => Result::Ok(address),
        Result::Err(error) => Result::Err(error),
    }
}

/// Both interfaces of one deployed contract.
#[derive(Drop, Copy)]
pub struct Mirror {
    pub address: ContractAddress,
    pub verifier: IVerifierDispatcher,
    pub sync: IRegistryMirrorDispatcher,
    pub safe: IRegistryMirrorSafeDispatcher,
}

pub fn at(address: ContractAddress) -> Mirror {
    Mirror {
        address,
        verifier: IVerifierDispatcher { contract_address: address },
        sync: IRegistryMirrorDispatcher { contract_address: address },
        safe: IRegistryMirrorSafeDispatcher { contract_address: address },
    }
}

pub fn deploy_as(
    config: MirrorConfig, registry: @InitialRegistry, entries: @Array<ByteArray>,
) -> Mirror {
    at(try_deploy(config, registry, entries).expect('deploy failed'))
}

/// A mirror of `nodes` nodes, with the block clock at `BASE_TIME`.
pub fn deploy(nodes: u32) -> Mirror {
    start_cheat_block_timestamp_global(BASE_TIME);
    deploy_as(config(), @registry(nodes), @entries())
}

pub fn assert_code(mirror: Mirror, attestation: Attestation, expected: u8, name: felt252) {
    let (ok, code) = mirror.verifier.verify(attestation, 0);
    assert(code == expected && ok == (expected == 0), name);
}

/// Everything a refused sync must leave alone.
pub fn state(mirror: Mirror) -> (u32, u256, u32, u32, u256) {
    let version = mirror.verifier.get_registry_version();
    let (entries, log_root) = mirror.sync.get_provider_log();
    (
        version,
        mirror.verifier.get_registry_root(version),
        mirror.verifier.get_total_nodes(),
        entries,
        log_root,
    )
}

// ---- Batches ----

/// The preimage of `version` with `writes`.
pub fn preimage(
    version: u32, published_at: u64, min_signatures: u8, writes: Span<(u32, PublicKey)>,
) -> ByteArray {
    let mut bytes: ByteArray = "";
    append_u32_be(ref bytes, version);
    append_u64_be(ref bytes, published_at);
    bytes.append_byte(min_signatures);
    bytes.append_byte(writes.len().try_into().unwrap());
    for write in writes {
        let (slot, key) = *write;
        bytes.append_byte(slot.try_into().unwrap());
        append_u256_be(ref bytes, key.x);
        append_u256_be(ref bytes, key.y);
    }
    bytes
}

/// All 64 slots of the mirror's newest version.
pub fn table(mirror: Mirror) -> Array<PublicKey> {
    let version = mirror.verifier.get_registry_version();
    let mut keys: Array<PublicKey> = array![];
    while keys.len() < 64 {
        keys.append(mirror.verifier.get_node_key(version, keys.len()));
    }
    keys
}

/// The preimage of the mirror's next version, published now, and the root it leads to.
pub fn next_version(
    mirror: Mirror, now: u64, min_signatures: u8, writes: Span<(u32, PublicKey)>,
) -> (ByteArray, u256) {
    let version = mirror.verifier.get_registry_version();
    let after = registry_sync::apply_writes(table(mirror).span(), writes);
    let root = registry_sync::registry_root(
        mirror.verifier.get_registry_root(version),
        version + 1,
        now,
        min_signatures,
        registry_sync::node_keys_hash(after.span()),
    );
    (preimage(version + 1, now, min_signatures, writes), root)
}

/// An attestation of the registry root `root` of `version`.
pub fn node_attestation(
    root: u256, version: u32, now: u64, node_bitmap: u64, key_id: u32,
) -> Attestation {
    attest(
        AttestationPayload {
            value: root,
            source_id: REGISTRY_SOURCE,
            registry_version: version,
            signatures_required: 3,
            timestamp: now * 1000,
        },
        node_bitmap,
        key_id,
    )
}

/// Advances the mirror by one version, signed by `node_bitmap` and the Molpha key.
pub fn advance(
    mirror: Mirror, now: u64, min_signatures: u8, writes: Span<(u32, PublicKey)>, node_bitmap: u64,
) {
    let (bytes, root) = next_version(mirror, now, min_signatures, writes);
    let version = mirror.verifier.get_registry_version() + 1;
    mirror
        .sync
        .sync_nodes(node_attestation(root, version, now, node_bitmap, MOLPHA_KEY), array![bytes]);
}

/// What the attestation of a provider batch says: the log root after `entries`.
pub fn provider_payload(
    mirror: Mirror, now: u64, entries: @Array<ByteArray>,
) -> AttestationPayload {
    let (_, mut root) = mirror.sync.get_provider_log();
    for entry in entries.span() {
        root = registry_sync::provider_log_root(root, entry);
    }
    AttestationPayload {
        value: root,
        source_id: PROVIDER_LOG_SOURCE,
        registry_version: mirror.verifier.get_registry_version(),
        signatures_required: 3,
        timestamp: now * 1000,
    }
}

// ---- Storage ----

/// Writes the entry of a next version, as if the mirror had synced it: the vectors have successors
/// that no batch could reach.
pub fn inject_successor(mirror: Mirror, version: u32, published_at: u64) {
    let (own, _) = mirror.verifier.get_activates_at(version);
    let live = registry_sync::count_nodes(table(mirror).span());
    let (slot_count, live_nodes) = live;
    let entry = RegistryEntry {
        exists: true,
        is_latest: false,
        slot_count,
        live_nodes,
        min_signatures: mirror.verifier.get_min_signatures(version),
        published_at: own,
    };
    store_entry(mirror, version, entry);
    store_entry(mirror, version + 1, RegistryEntry { is_latest: true, published_at, ..entry });
}

fn store_entry(mirror: Mirror, version: u32, entry: RegistryEntry) {
    let packed: u128 = StorePacking::pack(entry);
    store(
        mirror.address,
        map_entry_address(selector!("registry_entries"), array![version.into()].span()),
        array![packed.into()].span(),
    );
}
