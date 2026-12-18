//! Gas benchmarks for the deployed `Verifier` contract.
//!
//! Each test performs exactly one call to the function under measurement (after
//! any setup), so `snforge test benchmarks --gas-report` yields per-selector
//! L2 gas with min / max / avg across scenarios.
//!
//! Run from `verifier/`:
//!   snforge test benchmarks --gas-report
//!   snforge test benchmarks --gas-report --detailed-resources
//!
//! `bench_gas_snapshot` runs every selector in one test so `snforge test
//! bench_gas_snapshot --gas-report` prints a single consolidated table. The
//! current numbers live in the repo README rather than here, so there is one
//! place to update when they move.
//!
//! Signer-scaling benchmarks (`bench_verify_N_signers`) use deterministic
//! payloads whose signers are the lowest N live slots; the signature bytes are
//! placeholders, so the full aggregation + Schnorr path is still measured and
//! the call ends in `R_BAD_SIGNATURE`.
//!
//! Setup: 18-node registry, EVM fixture source_id/timestamp.
//! `signatures_required` = 3 for ≤5 signers, else `signer_count - 2`. Committee
//! selection is not part of verification, so the cost is aggregation and Schnorr.

use snforge_std::{
    start_cheat_block_timestamp, start_cheat_caller_address, stop_cheat_caller_address,
};
use verifier::interface::{
    Attestation, AttestationPayload, IVerifierDispatcher, IVerifierDispatcherTrait,
};
use verifier::{bitmap, secp256k1_utils as ec, verify_codes};
use super::fixtures::{NODE_COUNT, SOURCE_ID, TIMESTAMP, compressed, fixture_nodes};
use super::support::{
    ADMIN, BENCH_NODE_COUNT, NO_MAX_AGE, TIMESTAMP_SECS, call_verify_bench, deploy,
    fixture_attestation, fixture_node_registration, provider_key, provider_pop_digest,
    register_fixture_nodes, register_nodes, register_provider, remove_provider_as_admin,
    run_verify_bench, sign, signed_attestation, signed_attestation_with_provider_key,
    tampered_attestation,
};

#[test]
fn bench_verify_3_signers() {
    run_verify_bench(3);
}

#[test]
fn bench_verify_5_signers() {
    run_verify_bench(5);
}

#[test]
fn bench_verify_9_signers() {
    run_verify_bench(9);
}

#[test]
fn bench_verify_12_signers() {
    run_verify_bench(12);
}

#[test]
fn bench_verify_18_signers() {
    run_verify_bench(18);
}

/// All signer-count scenarios on one 18-node registry → single `verify` gas table.
#[test]
fn bench_verify_signer_scaling() {
    let dispatcher = deploy();
    register_nodes(dispatcher, BENCH_NODE_COUNT);
    call_verify_bench(dispatcher, 3);
    call_verify_bench(dispatcher, 5);
    call_verify_bench(dispatcher, 9);
    call_verify_bench(dispatcher, 12);
    call_verify_bench(dispatcher, 18);
}

#[test]
fn bench_verify_success() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, NODE_COUNT);
    let (ok, code) = dispatcher.verify(fixture_attestation(), NO_MAX_AGE);
    assert(ok && code == verify_codes::R_OK, 'must verify');
}

#[test]
fn bench_verify_reject_tampered() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, NODE_COUNT);
    let (ok, code) = dispatcher.verify(tampered_attestation(), NO_MAX_AGE);
    assert(!ok && code == verify_codes::R_BAD_SIGNATURE, 'must reject');
}

#[test]
fn bench_add_node_first() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 1);
    assert(dispatcher.get_total_nodes() == 1, 'one node');
}

#[test]
fn bench_add_node_last() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, NODE_COUNT);
    assert(dispatcher.get_registry_version() == NODE_COUNT, 'version');
}

/// Identity and 0-based index of the fixture node used by the removal benches.
fn removal_target(index: u32) -> felt252 {
    let nodes = fixture_nodes();
    let (prefix, x, _) = *nodes.at(index);
    let (px, py) = ec::decompress(@compressed(prefix, x));
    ec::point_eth_address(px, py)
}

#[test]
fn bench_remove_node() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, NODE_COUNT);

    let address = dispatcher.contract_address;
    let removed_index: u32 = 4;
    let removed_id = removal_target(removed_index);

    start_cheat_caller_address(address, ADMIN());
    dispatcher.remove_node(removed_id, removed_index);
    stop_cheat_caller_address(address);

    // Index 4 is a hole now, not the last slot, so the slot count stays.
    assert(dispatcher.get_total_nodes() == NODE_COUNT, 'hole left in place');
}

#[test]
fn bench_view_get_total_nodes() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, NODE_COUNT);
    assert(dispatcher.get_total_nodes() == NODE_COUNT, 'total nodes');
}

#[test]
fn bench_view_get_aggregate_key() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, NODE_COUNT);
    let (_x, _y) = dispatcher.get_aggregate_key();
}

/// One-shot snapshot: all selectors in a single test for a consolidated gas report.
#[test]
fn bench_gas_snapshot() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, NODE_COUNT);

    let (ok, _) = dispatcher.verify(fixture_attestation(), NO_MAX_AGE);
    assert(ok, 'ok');
    let (rejected, _) = dispatcher.verify(tampered_attestation(), NO_MAX_AGE);
    assert(!rejected, 'reject');
    assert(dispatcher.get_total_nodes() == NODE_COUNT, 'total');
    let (_x, _y) = dispatcher.get_aggregate_key();

    let address = dispatcher.contract_address;
    let removed_index: u32 = 4;
    let removed_id = removal_target(removed_index);

    start_cheat_caller_address(address, ADMIN());
    dispatcher.remove_node(removed_id, removed_index);
    stop_cheat_caller_address(address);
}

// ---------------------------------------------------------------------------
// Provider signers. Each test ends in the one call it measures; `add_node` / `add_provider`
// rows of the gas report also include the setup calls, so read the call named in the test.
// A provider slot sets the key table's length (storage index `65 + slot`), and every later
// registry mutation copies the whole table forward, so node operations are measured beside a
// provider in slot 1 and in slot 191.
// ---------------------------------------------------------------------------

fn bench_provider_payload(dispatcher: IVerifierDispatcher, value: u256) -> AttestationPayload {
    AttestationPayload {
        value,
        source_id: SOURCE_ID(),
        registry_version: dispatcher.get_registry_version(),
        signatures_required: 5,
        timestamp: TIMESTAMP,
    }
}

fn bench_provider_registry(slot: u32) -> IVerifierDispatcher {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, NODE_COUNT);
    if slot != 0 {
        register_provider(dispatcher, slot, 7);
    }
    dispatcher
}

#[test]
fn bench_provider_add_slot_1() {
    bench_provider_registry(1);
}

#[test]
fn bench_provider_add_slot_191() {
    bench_provider_registry(191);
}

#[test]
fn bench_provider_remove_slot_1() {
    let dispatcher = bench_provider_registry(1);
    remove_provider_as_admin(dispatcher, 1);
}

#[test]
fn bench_provider_remove_slot_191() {
    let dispatcher = bench_provider_registry(191);
    remove_provider_as_admin(dispatcher, 191);
}

/// The 12th node with a provider registered first: the report's `add_node` max is that call.
fn bench_add_twelfth_node_beside(slot: u32) {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, NODE_COUNT - 1);
    if slot != 0 {
        register_provider(dispatcher, slot, 7);
    }
    let (comp, pop, _) = fixture_node_registration(dispatcher, NODE_COUNT - 1);
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_node(comp, pop);
    stop_cheat_caller_address(dispatcher.contract_address);
}

#[test]
fn bench_provider_add_node_beside_slot_1() {
    bench_add_twelfth_node_beside(1);
}

#[test]
fn bench_provider_add_node_beside_slot_191() {
    bench_add_twelfth_node_beside(191);
}

fn bench_remove_node_beside(slot: u32) {
    let dispatcher = bench_provider_registry(slot);
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.remove_node(removal_target(4), 4);
    stop_cheat_caller_address(dispatcher.contract_address);
}

#[test]
fn bench_provider_remove_node_beside_slot_1() {
    bench_remove_node_beside(1);
}

#[test]
fn bench_provider_remove_node_beside_slot_191() {
    bench_remove_node_beside(191);
}

/// Five nodes on a registry that also holds a provider: the node-only reference for the
/// provider rounds below (same registry, same signer count).
fn bench_verify_five_nodes_beside(slot: u32) {
    let dispatcher = bench_provider_registry(slot);
    let attestation = signed_attestation(bench_provider_payload(dispatcher, 1), 0x1f);
    let (ok, code) = dispatcher.verify(attestation, NO_MAX_AGE);
    assert(ok && code == verify_codes::R_OK, 'must verify');
}

#[test]
fn bench_provider_verify_five_nodes_beside_slot_1() {
    bench_verify_five_nodes_beside(1);
}

#[test]
fn bench_provider_verify_five_nodes_beside_slot_191() {
    bench_verify_five_nodes_beside(191);
}

fn provider_round(dispatcher: IVerifierDispatcher, slot: u32) -> Attestation {
    let bitmap: u256 = 0xf + bitmap::two_pow(64 + slot);
    signed_attestation(bench_provider_payload(dispatcher, 2), bitmap)
}

/// Four nodes and the provider, `signatures_required` 5.
fn bench_verify_provider_round(slot: u32) {
    let dispatcher = bench_provider_registry(slot);
    let (ok, code) = dispatcher.verify(provider_round(dispatcher, slot), NO_MAX_AGE);
    assert(ok && code == verify_codes::R_OK, 'must verify');
}

#[test]
fn bench_provider_verify_round_slot_1() {
    bench_verify_provider_round(1);
}

#[test]
fn bench_provider_verify_round_slot_191() {
    bench_verify_provider_round(191);
}

/// Slot 1 held by `provider_key(1)`, `(6)` and `(9)` in turn, each removed before the next.
/// A provider round at the version of key `k` walks back `2 - k` history entries.
fn bench_verify_reused_slot(k: u32) {
    let dispatcher = deploy();
    // At the fixture's time, so every older version is inside its grace window.
    start_cheat_block_timestamp(dispatcher.contract_address, TIMESTAMP_SECS);
    register_fixture_nodes(dispatcher, NODE_COUNT);
    let keys: Array<u32> = array![1, 6, 9];
    let mut held: Array<u32> = array![];
    let mut i: u32 = 0;
    while i < 3 {
        if i != 0 {
            remove_provider_as_admin(dispatcher, 1);
        }
        let (comp, sk) = provider_key(*keys.at(i));
        let (px, py) = ec::decompress(@comp);
        let pop = sign(px, py, sk, provider_pop_digest(dispatcher.contract_address, @comp));
        start_cheat_caller_address(dispatcher.contract_address, ADMIN());
        dispatcher.add_provider(1, comp, pop, 100 + i);
        stop_cheat_caller_address(dispatcher.contract_address);
        held.append(dispatcher.get_registry_version());
        i += 1;
    }
    let payload = AttestationPayload {
        value: 3,
        source_id: SOURCE_ID(),
        registry_version: *held.at(k),
        signatures_required: 5,
        timestamp: TIMESTAMP,
    };
    let attestation = signed_attestation_with_provider_key(
        payload, 0xf + bitmap::two_pow(65), *keys.at(k),
    );
    let (ok, code) = dispatcher.verify(attestation, NO_MAX_AGE);
    assert(ok && code == verify_codes::R_OK, 'must verify');
}

#[test]
fn bench_provider_verify_reused_slot_head() {
    bench_verify_reused_slot(2);
}

#[test]
fn bench_provider_verify_reused_slot_one_back() {
    bench_verify_reused_slot(1);
}

#[test]
fn bench_provider_verify_reused_slot_two_back() {
    bench_verify_reused_slot(0);
}

fn bench_verify_provenance(slot: u32) {
    let dispatcher = bench_provider_registry(slot);
    let (ok, code) = dispatcher.verify_provenance(provider_round(dispatcher, slot), NO_MAX_AGE, 7);
    assert(ok && code == verify_codes::R_OK, 'must name the provider');
}

#[test]
fn bench_provider_verify_provenance_slot_1() {
    bench_verify_provenance(1);
}

#[test]
fn bench_provider_verify_provenance_slot_191() {
    bench_verify_provenance(191);
}

#[test]
fn bench_provider_id_at_slot_191() {
    let dispatcher = bench_provider_registry(191);
    let version = dispatcher.get_registry_version();
    assert(dispatcher.provider_id_at(version, 191) == (true, 7), 'id');
}
