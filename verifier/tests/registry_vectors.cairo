//! The mirror against the Rust reference's `registry_sync.vectors`: roots, logs, malformed data,
//! and whole batches with their real signatures.
//!
//! Every accepted batch must be accepted here and every refused one refused. The reason is compared
//! too, through `assert_reason`: this contract checks the signature before it reads the batch, so
//! where two rules refuse the same batch it may name the other one.

use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
};
use verifier::interface::{
    IRegistryMirrorDispatcherTrait, IRegistryMirrorSafeDispatcherTrait, IVerifierDispatcherTrait,
    InitialRegistry, MirrorConfig, PublicKey,
};
use verifier::{registry_sync, verify_codes};
use super::data::{Batch, Devnet, LogLine, Reject, Version, Window, load};
use super::support::{
    Mirror, attest, config, deploy_as, entries, inject_successor, payload, registry, state,
    try_deploy,
};

const FIRST_VERSION: u32 = 7;

fn versions() -> Array<Version> {
    load("tests/data/versions.txt")
}

fn log() -> Array<LogLine> {
    load("tests/data/log.txt")
}

fn vector_config(max_age: u64) -> MirrorConfig {
    MirrorConfig { max_age, ..load("tests/data/config.txt") }
}

fn at_version(v: @Version) -> InitialRegistry {
    InitialRegistry {
        version: *v.version,
        previous_root: *v.previous_root,
        published_at: *v.published_at,
        min_signatures: *v.min_signatures,
        node_keys: v.node_keys.clone(),
    }
}

/// The first `count` entries. Line 0 is the root of the empty log.
fn log_entries(log: @Array<LogLine>, count: u32) -> Array<ByteArray> {
    let mut entries: Array<ByteArray> = array![];
    while entries.len() < count {
        entries.append(log.at(entries.len() + 1).entry.clone());
    }
    entries
}

fn full_table(v: @Version) -> Array<PublicKey> {
    let mut table = v.node_keys.clone();
    while table.len() < 64 {
        table.append(PublicKey { x: 0, y: 0 });
    }
    table
}

// ---- Roots ----

#[test]
fn a_mirror_deployed_at_any_version_has_its_root() {
    let versions = versions();
    assert(versions.len() == 9, 'nine versions');
    for v in versions.span() {
        let mirror = deploy_as(vector_config(3600), @at_version(v), @array![]);
        assert(mirror.verifier.get_registry_version() == *v.version, 'version');
        assert(mirror.verifier.get_registry_root(*v.version) == *v.root, 'root');
        assert(
            registry_sync::node_keys_hash(full_table(v).span()) == *v.node_keys_hash, 'node table',
        );
    }
}

/// The first version has no previous root on Solana; both ways to say so agree.
#[test]
fn the_first_version_starts_from_the_anchor() {
    let versions = versions();
    let first = versions.at(0);
    let config = vector_config(3600);
    assert(registry_sync::registry_anchor(config.program_id) == *first.previous_root, 'anchor');
    let mut initial = at_version(first);
    initial.previous_root = 0;
    let mirror = deploy_as(config, @initial, @array![]);
    assert(mirror.verifier.get_registry_root(FIRST_VERSION) == *first.root, 'root');
}

#[test]
fn every_log_root() {
    let versions = versions();
    let log = log();
    assert(log.len() == 8, 'eight log lines');
    let mut i: u32 = 0;
    while i < log.len() {
        let mirror = deploy_as(
            vector_config(3600), @at_version(versions.at(0)), @log_entries(@log, i),
        );
        assert(mirror.sync.get_provider_log() == (i, *log.at(i).root), 'log root');
        i += 1;
    }
}

/// Real data: what `scripts/mirror-state.mjs` read from the dev program on Solana devnet leads to
/// the two roots that program stores.
#[test]
fn a_mirror_of_solana_devnet_reaches_solanas_roots() {
    let d: Devnet = load("tests/data/devnet.txt");
    let mirror = deploy_as(d.config, @d.registry, @d.entries);
    assert(mirror.verifier.get_registry_root(d.registry.version) == d.root, 'root');
    assert(
        mirror.sync.get_provider_log() == (d.entries.len(), d.provider_log_root),
        'provider log root',
    );
    assert(mirror.verifier.provider_of(1) == (true, 0), 'the Molpha signer');
}

// ---- Malformed data ----

/// Exposed as a contract-free call, so a refusal is a panic of this test: one test per case would
/// be needed to catch it. The constructor and `sync_nodes` are the two callers; here the batch is
/// signed by nobody, so the parser is reached through a dispatcher of its own.
#[starknet::interface]
trait IParser<T> {
    fn parse(
        self: @T,
        bytes: ByteArray,
        table: Array<PublicKey>,
        version: u32,
        published_at: u64,
        min_signatures: u8,
    ) -> u256;
}

#[starknet::contract]
mod Parser {
    use verifier::interface::PublicKey;
    use verifier::registry_sync;

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl ParserImpl of super::IParser<ContractState> {
        fn parse(
            self: @ContractState,
            bytes: ByteArray,
            table: Array<PublicKey>,
            version: u32,
            published_at: u64,
            min_signatures: u8,
        ) -> u256 {
            let p = registry_sync::parse_preimage(
                @bytes, table.span(), version, published_at, min_signatures,
            );
            registry_sync::node_keys_hash(
                registry_sync::apply_writes(table.span(), p.writes.span()).span(),
            )
        }
    }
}

fn parser() -> IParserSafeDispatcher {
    let (contract_address, _) = declare("Parser")
        .unwrap()
        .contract_class()
        .deploy(@array![])
        .unwrap();
    IParserSafeDispatcher { contract_address }
}

#[test]
#[feature("safe_dispatcher")]
fn every_preimage_leads_to_the_next_table() {
    let versions = versions();
    let parser = parser();
    let mut i: u32 = 1;
    while i < versions.len() {
        let from = versions.at(i - 1);
        let hash = parser
            .parse(
                versions.at(i).preimage.clone(),
                full_table(from),
                *from.version,
                *from.published_at,
                *from.min_signatures,
            )
            .unwrap();
        assert(hash == *versions.at(i).node_keys_hash, 'node table');
        i += 1;
    }
}

#[test]
#[feature("safe_dispatcher")]
fn every_refused_preimage() {
    let versions = versions();
    let rejects: Array<Reject> = load("tests/data/rejects.txt");
    assert(rejects.len() == 14, 'fourteen rejects');
    let parser = parser();
    for r in rejects.span() {
        let from = versions.at(*r.at - FIRST_VERSION);
        match parser
            .parse(
                r.bytes.clone(),
                full_table(from),
                *from.version,
                *from.published_at,
                *from.min_signatures,
            ) {
            Result::Ok(_) => core::panic_with_felt252(*r.name),
            Result::Err(error) => assert(*error.at(0) == *r.reason, *r.name),
        }
    }
}

#[test]
fn every_refused_entry() {
    let versions = versions();
    let log = log();
    let rejects: Array<Reject> = load("tests/data/log_rejects.txt");
    assert(rejects.len() == 20, 'twenty rejects');
    let registry = at_version(versions.at(0));
    for r in rejects.span() {
        let mut entries = log_entries(@log, *r.at);
        entries.append(r.bytes.clone());
        match try_deploy(vector_config(3600), @registry, @entries) {
            Result::Ok(_) => core::panic_with_felt252(*r.name),
            Result::Err(error) => assert(*error.at(0) == *r.reason, *r.name),
        }
    }
}

// ---- Batches ----

#[test]
fn node_batches_part_1() {
    run_batches(load("tests/data/syncs.txt"), 37, true, 0);
}

#[test]
fn node_batches_part_2() {
    run_batches(load("tests/data/syncs.txt"), 37, true, 1);
}

#[test]
fn node_batches_part_3() {
    run_batches(load("tests/data/syncs.txt"), 37, true, 2);
}

#[test]
fn provider_batches_part_1() {
    run_batches(load("tests/data/psyncs.txt"), 26, false, 0);
}

#[test]
fn provider_batches_part_2() {
    run_batches(load("tests/data/psyncs.txt"), 26, false, 1);
}

#[test]
fn provider_batches_part_3() {
    run_batches(load("tests/data/psyncs.txt"), 26, false, 2);
}

/// Runs every third batch from `part`, so the parts run beside each other.
#[feature("safe_dispatcher")]
fn run_batches(batches: Array<Batch>, count: u32, nodes: bool, part: u32) {
    let versions = versions();
    let log = log();
    assert(batches.len() == count, 'batch count');
    let mut accepted: u32 = 0;
    let mut i = part;
    while i < count {
        let b = batches.at(i);
        let name = *b.name;
        let mirror = deploy_as(
            vector_config(*b.max_age),
            @at_version(versions.at(*b.version - FIRST_VERSION)),
            @log_entries(@log, *b.log_entries),
        );
        if *b.successor_published_at != 0 {
            inject_successor(mirror, *b.version, *b.successor_published_at);
        }
        start_cheat_block_timestamp_global(*b.clock);
        let before = state(mirror);
        let result = if nodes {
            mirror.safe.sync_nodes(*b.attestation, b.items.clone())
        } else {
            mirror.safe.sync_providers(*b.attestation, b.items.clone())
        };
        match result {
            Result::Ok(()) => {
                assert(*b.outcome == 'ok', name);
                accepted += 1;
                if nodes {
                    assert_holds_every_version(mirror, versions.span(), b);
                } else {
                    let end = *b.log_entries + b.items.len();
                    assert(mirror.sync.get_provider_log() == (end, *log.at(end).root), name);
                }
            },
            Result::Err(error) => {
                assert_reason(error.span(), *b.outcome, name);
                assert(state(mirror) == before, name);
            },
        }
        i += 3;
    }
    assert(accepted > 1, 'the vectors accept some');
}

/// A batch stores each version it passes through, not only the last one.
fn assert_holds_every_version(mirror: Mirror, versions: Span<Version>, b: @Batch) {
    let head = *b.attestation.payload.registry_version;
    assert(mirror.verifier.get_registry_version() == head, *b.name);
    assert(head == *b.version + b.items.len(), *b.name);
    let mut version = *b.version;
    while version <= head {
        let expected = versions.at(version - FIRST_VERSION);
        assert(mirror.verifier.get_registry_root(version) == *expected.root, *b.name);
        assert(
            mirror.verifier.get_activates_at(version) == (*expected.published_at, true), *b.name,
        );
        assert(mirror.verifier.get_min_signatures(version) == *expected.min_signatures, *b.name);
        let table = full_table(expected);
        let mut slot: u32 = 0;
        // Past the vectors' last slot everything is empty; a few more slots show it.
        while slot < expected.node_keys.len() + 3 && slot < 64 {
            assert(mirror.verifier.get_node_key(version, slot) == *table.at(slot), *b.name);
            slot += 1;
        }
        version += 1;
    }
}

fn assert_reason(error: Span<felt252>, reason: felt252, name: felt252) {
    if *error.at(0) == reason {
        return;
    }
    assert(*error.at(0) == 'AttestationRejected', name);
    let code: u8 = (*error.at(1)).try_into().unwrap();
    let named = if reason == 'SignerNotShared' {
        // A node that is not live here, or that signed with a key this mirror does not hold.
        code == verify_codes::R_BAD_QUORUM || code == verify_codes::R_BAD_SIGNATURE
    } else if reason == 'VersionNotValid' {
        code == verify_codes::R_NOT_YET_ACTIVE || code == verify_codes::R_VERSION_EXPIRED
    } else if reason == 'WrongVersion' {
        code == verify_codes::R_BAD_REGISTRY_VERSION
    } else if reason == 'SignaturesRequiredTooLow'
        || reason == 'UnknownProviderKey'
        || reason == 'ProviderKeyNotActive'
        || reason == 'ProviderKeyRevoked' {
        code == verify_codes::R_BAD_QUORUM
    } else if reason == 'InsufficientSigners' || reason == 'InvalidSignersBitmap' {
        code == verify_codes::R_MALFORMED
    } else if reason == 'InvalidAggregateSignature' {
        code == verify_codes::R_BAD_SIGNATURE
    } else {
        false
    };
    assert(named, name);
}

// ---- Window and floor ----

#[test]
fn every_window() {
    let windows: Array<Window> = load("tests/data/windows.txt");
    assert(windows.len() == 5, 'five windows');
    for w in windows.span() {
        let mut initial = registry(3);
        initial.published_at = *w.published_at;
        let mirror = deploy_as(config(), @initial, @entries());
        if *w.successor_published_at != 0 {
            inject_successor(mirror, 1, *w.successor_published_at);
        }
        let mut p = payload(3);
        p.timestamp = *w.timestamp;
        let (ok, code) = mirror.verifier.verify(attest(p, 7, 0), 0);
        assert(ok == *w.accepted, *w.name);
        assert(
            ok || code == verify_codes::R_NOT_YET_ACTIVE || code == verify_codes::R_VERSION_EXPIRED,
            *w.name,
        );
    }
}

#[test]
fn every_floor() {
    let floors: Array<u32> = load("tests/data/floors.txt");
    assert(floors.len() == 65, 'floors for 0 to 64 nodes');
    let mut live: u32 = 0;
    while live < 65 {
        if *floors.at(live) == 0 {
            assert(live < 3, 'no batch below three nodes');
        } else {
            assert(registry_sync::sync_floor(live) == *floors.at(live), 'floor');
        }
        live += 1;
    }
}
