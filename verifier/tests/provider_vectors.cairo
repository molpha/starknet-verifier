//! The Cairo verifier against the Rust verifier's provider vectors
//! (`molpha-verifier/tests/fixtures/provider_bits.vectors`, converted to
//! `provider_vectors_data.cairo` by `scripts/gen_provider_vectors.mjs`). The EVM verifier runs
//! the same vectors in `test/integration/ProviderVectors.t.sol`.
//!
//! The vectors' signatures are used verbatim, never re-signed here. The registries are built
//! through the real `add_node` / `add_provider` / `remove_provider` path, with keys derived from
//! the vectors' key scheme, and every stored key is compared with the vectors' records.
//!
//! The vectors name the registries v12 (`base`), v13 (`ejected`) and v14 (`reused`), and their
//! signed messages commit to those numbers. Building them takes more transitions (12 nodes, then
//! one per provider change), so they land on v14, v15 and v16. The test then copies the storage
//! of v14..v16 (the registry entry and every key slot) over v12..v14 with snforge's `load` /
//! `store`, and checks the copy through the contract's own views before running a case.

use snforge_std::{
    load, map_entry_address, start_cheat_block_timestamp, start_cheat_caller_address,
    stop_cheat_caller_address, store,
};
use verifier::byte_utils::{append_u256_be, keccak_bytes};
use verifier::constants::CURVE_ORDER_Q;
use verifier::interface::{
    Attestation, AttestationPayload, IVerifierDispatcher, IVerifierDispatcherTrait,
    SchnorrSignature,
};
use verifier::{secp256k1_utils as ec, verify_codes};
use super::fixtures::compressed;
use super::provider_vectors_data::{
    PV_NODE_COUNT, PV_SOURCE_ID, PV_TIMESTAMP, PV_VALUE, PvRecord, pv_cases, pv_records,
    pv_registry_slot_counts, pv_registry_versions,
};
use super::support::{ADMIN, NO_MAX_AGE, deploy, pop_digest, provider_pop_digest, sign};

/// `2^32`, the stride `Verifier::slot` packs `(version, index)` with.
const SLOT_STRIDE: felt252 = 0x100000000;
/// Felts in one stored `RegistryEntry` (`exists`, `is_latest`, `node_count`, `activates_at`).
const REGISTRY_ENTRY_FELTS: felt252 = 4;

/// keccak256("MOLPHA_VERIFIER_TEST_KEY" ‖ uint256(n)) mod (q - 1) + 1, `n` as a 32-byte
/// big-endian word, as `MolphaSigLib.testSecret` and the vectors' generator derive it.
fn test_secret(n: u32) -> u256 {
    let mut buf: ByteArray = "MOLPHA_VERIFIER_TEST_KEY";
    append_u256_be(ref buf, n.into());
    let q = CURVE_ORDER_Q();
    (keccak_bytes(@buf) % (q - 1)) + 1
}

fn compressed_of(sk: u256) -> (ByteArray, u256, u256) {
    let (px, py) = ec::coords(ec::mul(ec::generator(), sk));
    let prefix: u8 = if py.low % 2 == 0 {
        2
    } else {
        3
    };
    (compressed(prefix, px), px, py)
}

fn add_node(dispatcher: IVerifierDispatcher, sk: u256) {
    let (comp, px, py) = compressed_of(sk);
    let pop = sign(px, py, sk, pop_digest(dispatcher.contract_address, @comp));
    dispatcher.add_node(comp, pop);
}

fn add_provider(dispatcher: IVerifierDispatcher, slot: u32, id: u32) {
    let sk = test_secret(200 + id);
    let (comp, px, py) = compressed_of(sk);
    let pop = sign(px, py, sk, provider_pop_digest(dispatcher.contract_address, @comp));
    dispatcher.add_provider(slot, comp, pop, id);
}

fn key_slot(version: u32, index: u32) -> felt252 {
    let v: felt252 = version.into();
    v * SLOT_STRIDE + index.into()
}

/// Makes version `alias` read exactly as version `built`: its registry entry and the key slots
/// `0..=slot_count` (index 0 is the running aggregate).
fn alias_version(dispatcher: IVerifierDispatcher, alias: u32, built: u32, slot_count: u32) {
    let target = dispatcher.contract_address;
    let built_entry = map_entry_address(selector!("registry_entries"), array![built.into()].span());
    let alias_entry = map_entry_address(selector!("registry_entries"), array![alias.into()].span());
    store(target, alias_entry, load(target, built_entry, REGISTRY_ENTRY_FELTS).span());

    let mut i: u32 = 0;
    while i <= slot_count {
        let from = array![key_slot(built, i)].span();
        let to = array![key_slot(alias, i)].span();
        let x_from = map_entry_address(selector!("key_x"), from);
        let y_from = map_entry_address(selector!("key_y"), from);
        store(target, map_entry_address(selector!("key_x"), to), load(target, x_from, 2).span());
        store(target, map_entry_address(selector!("key_y"), to), load(target, y_from, 2).span());
        i += 1;
    }

    // The copy reads back through the contract: the entry, then a provider slot's id.
    let (built_at, built_exists) = dispatcher.get_activates_at(built);
    let (alias_at, alias_exists) = dispatcher.get_activates_at(alias);
    assert(built_exists && alias_exists && alias_at == built_at, 'alias entry');
    assert(
        dispatcher.provider_id_at(alias, 2) == dispatcher.provider_id_at(built, 2), 'alias keys',
    );
}

/// Builds the three registries at v14 (base), v15 (ejected) and v16 (reused).
fn deploy_vector_registries() -> IVerifierDispatcher {
    let dispatcher = deploy();
    // Register at the vectors' time, so each version is active (and its successor inside the
    // grace window) at the attestation timestamp.
    start_cheat_block_timestamp(dispatcher.contract_address, PV_TIMESTAMP / 1000);
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    let mut i: u32 = 0;
    while i < PV_NODE_COUNT {
        add_node(dispatcher, test_secret(i + 1));
        i += 1;
    }
    assert(dispatcher.get_registry_version() == 12, 'twelve nodes at v12');
    add_provider(dispatcher, 1, 7);
    add_provider(dispatcher, 2, 9); // v14 = base
    dispatcher.remove_provider(1); // v15 = ejected
    add_provider(dispatcher, 1, 11); // v16 = reused
    stop_cheat_caller_address(dispatcher.contract_address);
    assert(dispatcher.get_registry_version() == 16, 'built through v16');
    dispatcher
}

fn is_live(records: @Array<PvRecord>, registry: u32, bit: u32) -> bool {
    let mut i: u32 = 0;
    let mut found = false;
    while i < records.len() {
        let r = *records.at(i);
        if r.registry == registry && r.bit == bit {
            found = true;
            break;
        }
        i += 1;
    }
    found
}

/// Registry index -> the version it was built at.
fn built_version(registry: u32) -> u32 {
    14 + registry
}

#[test]
fn provider_vectors_registries_match_the_records() {
    let dispatcher = deploy_vector_registries();
    let target = dispatcher.contract_address;
    let counts = pv_registry_slot_counts();

    // Every live key named by a record sits at its bit, and its provider id resolves.
    let records = pv_records();
    let mut i: u32 = 0;
    while i < records.len() {
        let r = *records.at(i);
        let version = built_version(r.registry);
        let at = array![key_slot(version, r.bit + 1)].span();
        let x = load(target, map_entry_address(selector!("key_x"), at), 2);
        let y = load(target, map_entry_address(selector!("key_y"), at), 2);
        assert(*x.at(0) == r.x.low.into() && *x.at(1) == r.x.high.into(), 'key x');
        assert(*y.at(0) == r.y.low.into() && *y.at(1) == r.y.high.into(), 'key y');
        if r.bit >= 64 {
            let (known, id) = dispatcher.provider_id_at(version, r.bit - 64);
            assert(known && id == r.provider_id, 'provider id');
        }
        i += 1;
    }

    // Every other slot of the table is a hole.
    let mut registry: u32 = 0;
    while registry < counts.len() {
        let version = built_version(registry);
        let mut bit: u32 = 0;
        while bit < *counts.at(registry) {
            if !is_live(@records, registry, bit) {
                let at = array![key_slot(version, bit + 1)].span();
                let x = load(target, map_entry_address(selector!("key_x"), at), 2);
                let y = load(target, map_entry_address(selector!("key_y"), at), 2);
                assert(*x.at(0) == 0 && *x.at(1) == 0 && *y.at(0) == 0 && *y.at(1) == 0, 'hole');
            }
            bit += 1;
        }
        registry += 1;
    }

    // The latest version (reused) is as wide as the vectors say.
    assert(dispatcher.get_total_nodes() == *counts.at(2), 'slot count');
}

#[test]
fn provider_vectors_every_case_matches_the_rust_outcome() {
    let dispatcher = deploy_vector_registries();
    let versions = pv_registry_versions();
    let counts = pv_registry_slot_counts();
    let mut registry: u32 = 0;
    while registry < versions.len() {
        alias_version(
            dispatcher, *versions.at(registry), built_version(registry), *counts.at(registry),
        );
        registry += 1;
    }

    let cases = pv_cases();
    assert(cases.len() == 22, 'case count');
    let mut i: u32 = 0;
    while i < cases.len() {
        let c = *cases.at(i);
        let attestation = Attestation {
            payload: AttestationPayload {
                value: PV_VALUE(),
                source_id: PV_SOURCE_ID(),
                registry_version: *versions.at(c.registry),
                signatures_required: c.signatures_required,
                timestamp: PV_TIMESTAMP,
            },
            signature: SchnorrSignature {
                signature: c.signature, commitment: c.commitment, signers_bitmap: c.signers_bitmap,
            },
        };

        let (ok, code) = dispatcher.verify(attestation, NO_MAX_AGE);
        assert!(code == c.verify_code, "verify code, case {}: got {}", i, code);
        assert!(ok == (c.verify_code == verify_codes::R_OK), "verify ok, case {}", i);

        let (ok, code) = dispatcher.verify_provenance(attestation, NO_MAX_AGE, c.provider_id);
        assert!(code == c.provenance_code, "provenance code, case {}: got {}", i, code);
        assert!(ok == (c.provenance_code == verify_codes::R_OK), "provenance ok, case {}", i);
        i += 1;
    }
}

