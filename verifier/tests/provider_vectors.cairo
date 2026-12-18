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
//! signed messages commit to those numbers. The 12 nodes take v1..v12, and `base` has both of
//! its providers at v12, while the contract publishes one version per provider change. So before
//! each of those two adds the test rewinds `registry_version` to 11 with snforge's `store` (entry
//! v11 made a copy of v12, which names the 12-node table as its `keys_version`), and both are
//! published as v12. The ejection and the reuse then land on v13 and v14 by the ordinary path.
//! The rewind is checked through the contract's own views; the provider records themselves are
//! written only by `add_provider` / `remove_provider`.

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
/// Felts in one stored `RegistryEntry`: it is packed into one `u128`, `keys_version` from
/// bit 74 (`RegistryEntryPacking`).
const REGISTRY_ENTRY_FELTS: felt252 = 1;
const ENTRY_KEYS_SHIFT: u256 = 0x400000000000000000000;
/// Felts in one stored `ProviderKey` (`x` and `y` as two felts each, then the packed span).
const PROVIDER_KEY_FELTS: felt252 = 5;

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

/// Makes the next mutation publish version `version + 1` over the current node table: the
/// counter goes back to `version` and entry `version` becomes a copy of the latest entry.
fn rewind_to(dispatcher: IVerifierDispatcher, version: u32) {
    let target = dispatcher.contract_address;
    let latest = dispatcher.get_registry_version();
    let total = dispatcher.get_total_nodes();
    let latest_entry = map_entry_address(
        selector!("registry_entries"), array![latest.into()].span(),
    );
    let rewound_entry = map_entry_address(
        selector!("registry_entries"), array![version.into()].span(),
    );
    store(target, rewound_entry, load(target, latest_entry, REGISTRY_ENTRY_FELTS).span());
    store(target, selector!("registry_version"), array![version.into()].span());
    assert(dispatcher.get_registry_version() == version, 'rewound');
    assert(dispatcher.get_total_nodes() == total, 'same node table');
}

/// Builds the three registries at v12 (base), v13 (ejected) and v14 (reused).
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
    rewind_to(dispatcher, 11);
    add_provider(dispatcher, 1, 7);
    rewind_to(dispatcher, 11);
    add_provider(dispatcher, 2, 9); // v12 = base
    dispatcher.remove_provider(1); // v13 = ejected
    add_provider(dispatcher, 1, 11); // v14 = reused
    stop_cheat_caller_address(dispatcher.contract_address);
    assert(dispatcher.get_registry_version() == 14, 'built through v14');
    dispatcher
}

/// The stored `(x, y)` of the provider key registered under `id` in `provider_slot`: the slot's
/// head, else its history.
fn stored_provider_key(
    dispatcher: IVerifierDispatcher, provider_slot: u32, id: u32,
) -> (u256, u256) {
    let target = dispatcher.contract_address;
    let mut found: Option<(u256, u256)> = Option::None;
    let head = load(
        target,
        map_entry_address(selector!("provider_heads"), array![provider_slot.into()].span()),
        PROVIDER_KEY_FELTS,
    );
    if span_id(*head.at(4)) == id {
        found = Option::Some(key_of(head.span()));
    }
    let mut i: u32 = 0;
    while found.is_none() && i < 4 {
        let entry = load(
            target,
            map_entry_address(
                selector!("provider_history"), array![key_slot(provider_slot, i)].span(),
            ),
            PROVIDER_KEY_FELTS,
        );
        if *entry.at(0) != 0 && span_id(*entry.at(4)) == id {
            found = Option::Some(key_of(entry.span()));
        }
        i += 1;
    }
    found.expect('provider key stored')
}

fn key_of(felts: Span<felt252>) -> (u256, u256) {
    (
        u256 { low: (*felts.at(0)).try_into().unwrap(), high: (*felts.at(1)).try_into().unwrap() },
        u256 { low: (*felts.at(2)).try_into().unwrap(), high: (*felts.at(3)).try_into().unwrap() },
    )
}

/// The id in a packed `KeySpan` (its low 32 bits).
fn span_id(packed: felt252) -> u32 {
    let value: u256 = packed.into();
    (value.low % 0x100000000).try_into().unwrap()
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
    12 + registry
}

/// The version holding `version`'s node table (`RegistryEntry.keys_version`).
fn version_keys(dispatcher: IVerifierDispatcher, version: u32) -> u32 {
    let entry = load(
        dispatcher.contract_address,
        map_entry_address(selector!("registry_entries"), array![version.into()].span()),
        REGISTRY_ENTRY_FELTS,
    );
    let packed: u256 = (*entry.at(0)).into();
    (packed / ENTRY_KEYS_SHIFT).try_into().unwrap()
}

#[test]
fn provider_vectors_registries_match_the_records() {
    let dispatcher = deploy_vector_registries();
    let target = dispatcher.contract_address;
    let counts = pv_registry_slot_counts();

    // Every live node key named by a record sits at its bit of the version's node table, and
    // every provider key in its slot's record, with its id resolving at that version.
    let records = pv_records();
    let mut i: u32 = 0;
    while i < records.len() {
        let r = *records.at(i);
        let version = built_version(r.registry);
        if r.bit < 64 {
            let at = array![key_slot(version_keys(dispatcher, version), r.bit + 1)].span();
            let x = load(target, map_entry_address(selector!("key_x"), at), 2);
            let y = load(target, map_entry_address(selector!("key_y"), at), 2);
            assert(*x.at(0) == r.x.low.into() && *x.at(1) == r.x.high.into(), 'key x');
            assert(*y.at(0) == r.y.low.into() && *y.at(1) == r.y.high.into(), 'key y');
        } else {
            let (known, id) = dispatcher.provider_id_at(version, r.bit - 64);
            assert(known && id == r.provider_id, 'provider id');
            let (x, y) = stored_provider_key(dispatcher, r.bit - 64, id);
            assert(x == r.x && y == r.y, 'provider key');
        }
        i += 1;
    }

    // Every other bit is empty: a node hole, or a provider slot with no key at that version.
    let mut registry: u32 = 0;
    while registry < counts.len() {
        let version = built_version(registry);
        let keys = version_keys(dispatcher, version);
        let mut bit: u32 = 0;
        while bit < *counts.at(registry) {
            if !is_live(@records, registry, bit) {
                if bit < 64 {
                    let at = array![key_slot(keys, bit + 1)].span();
                    let x = load(target, map_entry_address(selector!("key_x"), at), 2);
                    let y = load(target, map_entry_address(selector!("key_y"), at), 2);
                    assert(
                        *x.at(0) == 0 && *x.at(1) == 0 && *y.at(0) == 0 && *y.at(1) == 0, 'hole',
                    );
                } else {
                    let (known, _) = dispatcher.provider_id_at(version, bit - 64);
                    assert(!known, 'empty provider slot');
                }
            }
            bit += 1;
        }
        registry += 1;
    }

    // The latest version holds the vectors' 12 nodes.
    assert(dispatcher.get_total_nodes() == PV_NODE_COUNT, 'node count');
}

#[test]
fn provider_vectors_every_case_matches_the_rust_outcome() {
    let dispatcher = deploy_vector_registries();
    let versions = pv_registry_versions();
    let mut registry: u32 = 0;
    while registry < versions.len() {
        assert(*versions.at(registry) == built_version(registry), 'built at the vector version');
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

