//! Provider signers (bits 64..255) and what they change.
//!
//! Bits 0..63 are node slots, and bit `64 + p` is provider slot `p`. Provider keys live in
//! versioned records apart from the node table: a provider change publishes a version that keeps
//! the node table. The aggregate key is the plain sum of every set bit, providers included, and
//! `signatures_required` counts every set bit: a provider bit is one signer, like a node bit,
//! and at most one provider bit may be set (Provider Signer Spec, Update 1).
//!
//! These tests build their own attestations with the Cairo-side signer in `support.cairo`.
//! The cross-VM check against the Rust verifier's vectors is in `provider_vectors.cairo`.

use snforge_std::{
    start_cheat_block_timestamp, start_cheat_caller_address, stop_cheat_caller_address,
};
use verifier::byte_utils::keccak_bytes;
use verifier::constants::{NODE_ACTIVE, NODE_NEVER, NODE_RETIRED, POP_DOMAIN, PROVIDER_POP_DOMAIN};
use verifier::interface::{
    Attestation, AttestationPayload, IVerifierDispatcher, IVerifierDispatcherTrait,
    SchnorrSignature,
};
use verifier::{secp256k1_utils as ec, verify_codes};
use super::fixtures::{NODE_COUNT, SOURCE_ID, TIMESTAMP, VALUE};
use super::support::{
    ADMIN, NO_MAX_AGE, TIMESTAMP_SECS, add_key, deploy, fixture_node_registration, provider_key,
    provider_registration, register_fixture_nodes, register_nodes, register_provider,
    remove_provider_as_admin, signed_attestation, synthetic_node,
};

const ID_ONE: u32 = 7;
const ID_TWO: u32 = 8;

/// A verifier whose clock reads the fixture timestamp, so each version activates at the
/// attestations' time and a superseded one is still inside its grace window. With the default
/// clock of 0 every version but the latest would be expired for a 2023 timestamp.
fn deploy_at_fixture_time() -> IVerifierDispatcher {
    let dispatcher = deploy();
    start_cheat_block_timestamp(dispatcher.contract_address, TIMESTAMP_SECS);
    dispatcher
}

/// Twelve fixture nodes, then two providers at slots 1 and 2.
fn deployed_with_vector_registry() -> IVerifierDispatcher {
    let dispatcher = deploy_at_fixture_time();
    register_fixture_nodes(dispatcher, NODE_COUNT);
    register_provider(dispatcher, 1, ID_ONE);
    register_provider(dispatcher, 2, ID_TWO);
    dispatcher
}

fn payload_for(
    dispatcher: IVerifierDispatcher, signatures_required: u8, salt: u256,
) -> AttestationPayload {
    AttestationPayload {
        value: VALUE() + salt,
        source_id: SOURCE_ID(),
        registry_version: dispatcher.get_registry_version(),
        signatures_required,
        timestamp: TIMESTAMP,
    }
}

/// A bitmap with the given bit positions set.
fn bits(positions: Span<u32>) -> u256 {
    let mut result: u256 = 0;
    let mut i: u32 = 0;
    while i < positions.len() {
        result = result | verifier::bitmap::two_pow(*positions.at(i));
        i += 1;
    }
    result
}

/// Five fixture nodes (3..7): none of them slot 0.
const FIVE_NODES: u256 = 0xf8;

fn provider_bit(slot: u32) -> u256 {
    verifier::bitmap::two_pow(64 + slot)
}

fn assert_verifies(dispatcher: IVerifierDispatcher, attestation: Attestation) {
    let (ok, code) = dispatcher.verify(attestation, NO_MAX_AGE);
    assert(ok, 'must verify');
    assert(code == verify_codes::R_OK, 'code must be R_OK');
}

fn assert_rejects(dispatcher: IVerifierDispatcher, attestation: Attestation, expected: u8) {
    let (ok, code) = dispatcher.verify(attestation, NO_MAX_AGE);
    assert(!ok, 'must reject');
    assert(code == expected, 'wrong rejection code');
}

fn assert_provenance(
    dispatcher: IVerifierDispatcher, attestation: Attestation, id: u32, ok: bool, code: u8,
) {
    let (got_ok, got_code) = dispatcher.verify_provenance(attestation, NO_MAX_AGE, id);
    assert(got_ok == ok, 'provenance ok mismatch');
    assert(got_code == code, 'provenance code mismatch');
}

// ---------------------------------------------------------------------------
// add_provider
// ---------------------------------------------------------------------------

#[test]
fn add_provider_publishes_a_version_and_names_the_key() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, NODE_COUNT);
    let version = dispatcher.get_registry_version();

    let key = register_provider(dispatcher, 2, ID_TWO);

    assert(dispatcher.get_registry_version() == version + 1, 'new version');
    assert(dispatcher.get_total_nodes() == NODE_COUNT, 'a provider is no node slot');
    let (known, id) = dispatcher.provider_id_at(version + 1, 2);
    assert(known && id == ID_TWO, 'held from the new version');
    let (known, _) = dispatcher.provider_id_at(version, 2);
    assert(!known, 'not in the version before');
    assert(dispatcher.get_provider_status(key) == NODE_ACTIVE, 'provider active');
    assert(dispatcher.get_node_status(key) == NODE_NEVER, 'not a node');
    assert(!dispatcher.is_node(key), 'is_node is for nodes');
    let (known, id) = dispatcher.provider_id_of_key(key);
    assert(known && id == ID_TWO, 'id resolves');

    let (known, _) = dispatcher.provider_id_of_key(0x1234);
    assert(!known, 'unknown key');
    assert(dispatcher.get_provider_status(0x1234) == NODE_NEVER, 'unknown status');
}

#[test]
fn provider_slots_are_independent_of_each_other() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 3);
    register_provider(dispatcher, 5, 5);
    register_provider(dispatcher, 2, 2);
    assert(dispatcher.get_total_nodes() == 3, 'nodes only');
    let latest = dispatcher.get_registry_version();
    let (known, _) = dispatcher.provider_id_at(latest, 3);
    assert(!known, 'a slot between them is empty');
    let (known, _) = dispatcher.provider_id_at(latest - 1, 2);
    assert(!known, 'slot 2 empty before its add');

    // Each provider signs a round of its own, so both keys are where their slots say. (Both at
    // once would be a bad quorum: one provider per attestation.)
    let payload = payload_for(dispatcher, 3, 0);
    assert_verifies(dispatcher, signed_attestation(payload, 0b11 | provider_bit(2)));
    assert_verifies(dispatcher, signed_attestation(payload, 0b11 | provider_bit(5)));
}

#[test]
fn the_first_and_last_provider_slots_are_accepted() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 5);
    register_provider(dispatcher, 1, 1);
    register_provider(dispatcher, 191, 191);
    assert(dispatcher.get_total_nodes() == 5, 'nodes only');

    // Bit 255 is the top bit of the high word.
    let payload = payload_for(dispatcher, 5, 0);
    let top = signed_attestation(payload, 0b11111 | provider_bit(191));
    assert_verifies(dispatcher, top);
    let first = signed_attestation(payload, 0b11111 | provider_bit(1));
    assert_verifies(dispatcher, first);
}

#[test]
#[should_panic(expected: ('Invalid provider slot',))]
fn add_provider_rejects_slot_zero() {
    let dispatcher = deploy();
    let (comp, pop, _) = provider_registration(dispatcher, 1);
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_provider(0, comp, pop, 1);
}

#[test]
#[should_panic(expected: ('Invalid provider slot',))]
fn add_provider_rejects_a_slot_past_the_bitmap() {
    let dispatcher = deploy();
    let (comp, pop, _) = provider_registration(dispatcher, 1);
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_provider(192, comp, pop, 1);
}

#[test]
#[should_panic(expected: ('Not protocol admin',))]
fn a_non_admin_cannot_add_a_provider() {
    let dispatcher = deploy();
    let (comp, pop, _) = provider_registration(dispatcher, 1);
    dispatcher.add_provider(1, comp, pop, 1);
}

#[test]
#[should_panic(expected: ('Not protocol admin',))]
fn a_non_admin_cannot_remove_a_provider() {
    let dispatcher = deploy();
    register_provider(dispatcher, 1, 1);
    dispatcher.remove_provider(1);
}

#[test]
#[should_panic(expected: ('Provider slot taken',))]
fn add_provider_rejects_a_taken_slot() {
    let dispatcher = deploy();
    register_provider(dispatcher, 3, 3);
    // A different key for the same slot: slot 4's key, with a proof that is valid for it.
    let (comp, pop, _) = provider_registration(dispatcher, 4);
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_provider(3, comp, pop, 4);
}

#[test]
#[should_panic(expected: ('Provider id taken',))]
fn add_provider_rejects_an_id_used_before() {
    let dispatcher = deploy();
    register_provider(dispatcher, 1, 7);
    let (comp, pop, _) = provider_registration(dispatcher, 2);
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_provider(2, comp, pop, 7);
}

#[test]
#[should_panic(expected: ('Provider id taken',))]
fn a_removed_providers_id_is_never_reused() {
    let dispatcher = deploy();
    register_provider(dispatcher, 1, 7);
    remove_provider_as_admin(dispatcher, 1);
    let (comp, pop, _) = provider_registration(dispatcher, 2);
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_provider(2, comp, pop, 7);
}

#[test]
fn id_zero_is_an_ordinary_id() {
    let dispatcher = deploy();
    let key = register_provider(dispatcher, 1, 0);
    let (known, id) = dispatcher.provider_id_of_key(key);
    assert(known && id == 0, 'known tells id 0 from none');
}

#[test]
#[should_panic(expected: ('Provider not eligible',))]
fn a_live_node_key_cannot_be_a_provider() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 2);
    // Fixture node 1's key with a provider-domain proof of its own.
    let nodes = super::fixtures::fixture_nodes();
    let (prefix, x, sk) = *nodes.at(1);
    let comp = super::fixtures::compressed(prefix, x);
    let (px, py) = ec::decompress(@comp);
    let pop = super::support::sign(
        px, py, sk, super::support::provider_pop_digest(dispatcher.contract_address, @comp),
    );
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_provider(1, comp, pop, 1);
}

#[test]
#[should_panic(expected: ('Provider not eligible',))]
fn a_retired_node_key_cannot_be_a_provider() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 2);
    let (comp, _, node) = fixture_node_registration(dispatcher, 1);

    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.remove_node(node, 1);

    let nodes = super::fixtures::fixture_nodes();
    let (_, _, sk) = *nodes.at(1);
    let (px, py) = ec::decompress(@comp);
    let pop = super::support::sign(
        px, py, sk, super::support::provider_pop_digest(dispatcher.contract_address, @comp),
    );
    dispatcher.add_provider(1, comp, pop, 1);
}

#[test]
#[should_panic(expected: ('Node not eligible',))]
fn a_provider_key_cannot_be_a_node() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 2);
    register_provider(dispatcher, 1, 1);
    // The provider's key with a node-domain proof of its own.
    let (comp, sk) = provider_key(1);
    let (px, py) = ec::decompress(@comp);
    let pop = super::support::sign(
        px, py, sk, super::support::pop_digest(dispatcher.contract_address, @comp),
    );
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_node(comp, pop);
}

#[test]
#[should_panic(expected: ('Provider not eligible',))]
fn a_retired_provider_key_cannot_come_back() {
    let dispatcher = deploy();
    register_provider(dispatcher, 1, 1);
    remove_provider_as_admin(dispatcher, 1);
    let (comp, pop, _) = provider_registration(dispatcher, 1);
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_provider(1, comp, pop, 2);
}

/// The two proofs are over different domains, so a node proof does not register a provider.
#[test]
#[should_panic(expected: ('Invalid PoP',))]
fn a_node_proof_does_not_register_a_provider() {
    let dispatcher = deploy();
    let (comp, sk) = provider_key(1);
    let (px, py) = ec::decompress(@comp);
    let node_proof = super::support::sign(
        px, py, sk, super::support::pop_digest(dispatcher.contract_address, @comp),
    );
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_provider(1, comp, node_proof, 1);
}

/// ...and a provider proof does not register a node.
#[test]
#[should_panic(expected: ('Invalid PoP',))]
fn a_provider_proof_does_not_register_a_node() {
    let dispatcher = deploy();
    let (comp, pop, _) = provider_registration(dispatcher, 1);
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_node(comp, pop);
}

#[test]
fn the_provider_pop_domain_is_the_keccak_of_its_label() {
    assert(keccak_bytes(@"MOLPHA_PROVIDER_POP_V1") == PROVIDER_POP_DOMAIN(), 'provider domain');
    assert(keccak_bytes(@"MOLPHA_VERIFIER_V1") == POP_DOMAIN(), 'node domain');
}

// ---------------------------------------------------------------------------
// the node segment is 64 slots
// ---------------------------------------------------------------------------

/// Nodes own bits 0..63, so a 65th node has no slot.
#[test]
#[should_panic(expected: ('Max nodes reached',))]
fn the_sixty_fifth_node_is_rejected() {
    let dispatcher = deploy();
    register_nodes(dispatcher, 64);
    assert(dispatcher.get_total_nodes() == 64, 'sixty-four nodes');

    let (comp, sk) = synthetic_node(64);
    add_key(dispatcher, comp, sk);
}

/// With 64 nodes and a provider, a freed node slot is still the next node's.
#[test]
fn a_node_never_takes_a_provider_slot_but_still_takes_a_node_hole() {
    let dispatcher = deploy();
    register_nodes(dispatcher, 64);
    register_provider(dispatcher, 3, 3);
    assert(dispatcher.get_total_nodes() == 64, 'nodes only');

    // Freeing node slot 9 lets a node in at slot 9, and the provider area is untouched.
    let (_, _, node9) = fixture_node_registration(dispatcher, 9);
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.remove_node(node9, 9);
    stop_cheat_caller_address(dispatcher.contract_address);

    let (comp, sk) = synthetic_node(64);
    let (px, py) = ec::decompress(@comp);
    add_key(dispatcher, comp, sk);
    assert(dispatcher.get_node_index(ec::point_eth_address(px, py)) == 9, 'took the lowest hole');
    assert(dispatcher.get_total_nodes() == 64, 'table width unchanged');
    let (known, id) = dispatcher.provider_id_at(dispatcher.get_registry_version(), 3);
    assert(known && id == 3, 'the provider carries over');
}

#[test]
#[should_panic(expected: ('Max nodes reached',))]
fn a_full_node_segment_refuses_a_node_even_with_holes_in_the_provider_segment() {
    let dispatcher = deploy();
    register_nodes(dispatcher, 64);
    register_provider(dispatcher, 3, 3);

    // Provider slots are no node slots, and the node table is full.
    let (comp, sk) = synthetic_node(64);
    add_key(dispatcher, comp, sk);
}

// ---------------------------------------------------------------------------
// remove_provider
// ---------------------------------------------------------------------------

#[test]
fn remove_provider_empties_the_slot_and_keeps_the_id_resolvable() {
    let dispatcher = deploy_at_fixture_time();
    register_fixture_nodes(dispatcher, 5);
    let first = register_provider(dispatcher, 1, 11);
    let second = register_provider(dispatcher, 4, 44);
    assert(dispatcher.get_total_nodes() == 5, 'nodes only');
    let before = dispatcher.get_registry_version();
    let payload_before = payload_for(dispatcher, 5, 0);
    let attested_before = signed_attestation(payload_before, 0b11111 | provider_bit(1));
    assert_verifies(dispatcher, attested_before);

    remove_provider_as_admin(dispatcher, 1);

    assert(dispatcher.get_registry_version() == before + 1, 'new version');
    assert(dispatcher.get_total_nodes() == 5, 'node table unchanged');
    let (known, _) = dispatcher.provider_id_at(before + 1, 1);
    assert(!known, 'empty from the removal on');
    let (known, id) = dispatcher.provider_id_at(before, 1);
    assert(known && id == 11, 'held in the version before');
    assert(dispatcher.get_provider_status(first) == NODE_RETIRED, 'retired');
    assert(dispatcher.get_provider_status(second) == NODE_ACTIVE, 'neighbour untouched');
    let (known, id) = dispatcher.provider_id_of_key(first);
    assert(known && id == 11, 'id outlives the provider');

    // The slot is empty in the new version; the provider in slot 4 is untouched.
    let payload = payload_for(dispatcher, 5, 0);
    assert_rejects(
        dispatcher,
        signed_attestation(payload, 0b11111 | provider_bit(1)),
        verify_codes::R_BAD_QUORUM,
    );
    assert_verifies(dispatcher, signed_attestation(payload, 0b11111 | provider_bit(4)));

    // The attestation made at the previous version keeps verifying through the grace window.
    assert_verifies(dispatcher, attested_before);
}

/// A provider change keeps the node table: the node aggregate and slot count carry over.
#[test]
fn provider_changes_keep_the_node_table() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 5);
    let (agg_x, agg_y) = dispatcher.get_aggregate_key();
    register_provider(dispatcher, 2, 2);
    register_provider(dispatcher, 7, 7);
    remove_provider_as_admin(dispatcher, 7);
    assert(dispatcher.get_total_nodes() == 5, 'node table unchanged');
    let (x, y) = dispatcher.get_aggregate_key();
    assert(x == agg_x && y == agg_y, 'node aggregate unchanged');
}

#[test]
#[should_panic(expected: ('Provider not found',))]
fn remove_provider_rejects_an_empty_slot_below_a_held_one() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 2);
    register_provider(dispatcher, 3, 3);
    remove_provider_as_admin(dispatcher, 2);
}

#[test]
#[should_panic(expected: ('Provider not found',))]
fn remove_provider_rejects_an_empty_slot_above_a_held_one() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 2);
    register_provider(dispatcher, 3, 3);
    remove_provider_as_admin(dispatcher, 9);
}

#[test]
#[should_panic(expected: ('Provider not found',))]
fn remove_provider_twice_is_rejected() {
    let dispatcher = deploy();
    register_provider(dispatcher, 3, 3);
    remove_provider_as_admin(dispatcher, 3);
    remove_provider_as_admin(dispatcher, 3);
}

#[test]
#[should_panic(expected: ('Invalid provider slot',))]
fn remove_provider_rejects_slot_zero() {
    let dispatcher = deploy();
    remove_provider_as_admin(dispatcher, 0);
}

#[test]
fn a_removed_providers_slot_is_reusable_by_a_new_key_and_id() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 2);
    let first = register_provider(dispatcher, 1, 1);
    remove_provider_as_admin(dispatcher, 1);

    // A different key in the same slot: slot 6's key, registered under slot 1.
    let (comp, sk) = provider_key(6);
    let (px, py) = ec::decompress(@comp);
    let pop = super::support::sign(
        px, py, sk, super::support::provider_pop_digest(dispatcher.contract_address, @comp),
    );
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_provider(1, comp, pop, 2);
    stop_cheat_caller_address(dispatcher.contract_address);

    let replacement = ec::point_eth_address(px, py);
    let (known, id) = dispatcher.provider_id_of_key(replacement);
    assert(known && id == 2, 'replacement id');
    let (known, id) = dispatcher.provider_id_of_key(first);
    assert(known && id == 1, 'previous holder keeps its id');
}

// ---------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------

/// Control: the unchanged node-only path.
#[test]
fn a_node_only_quorum_still_verifies() {
    let dispatcher = deployed_with_vector_registry();
    let attestation = signed_attestation(payload_for(dispatcher, 5, 1), FIVE_NODES);
    assert_verifies(dispatcher, attestation);
}

#[test]
fn the_provider_counts_toward_the_threshold() {
    let dispatcher = deployed_with_vector_registry();
    let four_nodes: u256 = 0x78;
    let three_nodes: u256 = 0x38;

    // A provider round: four nodes and the provider meet a threshold of five.
    let met = signed_attestation(payload_for(dispatcher, 5, 2), four_nodes | provider_bit(1));
    assert_verifies(dispatcher, met);

    // Three nodes and the provider are four signers: short of five.
    let short = signed_attestation(payload_for(dispatcher, 5, 3), three_nodes | provider_bit(1));
    assert_rejects(dispatcher, short, verify_codes::R_MALFORMED);

    // Five nodes and the provider meet six; more signers than the threshold is fine.
    let six = signed_attestation(payload_for(dispatcher, 6, 4), FIVE_NODES | provider_bit(1));
    assert_verifies(dispatcher, six);
    let over = signed_attestation(payload_for(dispatcher, 3, 20), FIVE_NODES | provider_bit(1));
    assert_verifies(dispatcher, over);
}

#[test]
fn a_provider_bit_alone_satisfies_a_threshold_of_one() {
    let dispatcher = deployed_with_vector_registry();
    let alone = signed_attestation(payload_for(dispatcher, 1, 5), provider_bit(1));
    assert_verifies(dispatcher, alone);

    let short = signed_attestation(payload_for(dispatcher, 2, 6), provider_bit(1));
    assert_rejects(dispatcher, short, verify_codes::R_MALFORMED);
}

#[test]
fn a_provider_bit_on_an_empty_slot_is_a_bad_quorum() {
    let dispatcher = deployed_with_vector_registry();
    let payload = payload_for(dispatcher, 5, 7);

    // Enough nodes, and a provider bit on slot 3, which holds no key; the signature is a
    // placeholder because the quorum check comes first. Slot 0 is reserved, bit 255 is past
    // the last slot.
    let empty = array![provider_bit(3), provider_bit(0), provider_bit(191)];
    let mut i: u32 = 0;
    while i < empty.len() {
        let attestation = Attestation {
            payload,
            signature: SchnorrSignature {
                signature: 1, commitment: 0x1, signers_bitmap: FIVE_NODES | *empty.at(i),
            },
        };
        assert_rejects(dispatcher, attestation, verify_codes::R_BAD_QUORUM);
        i += 1;
    }
}

#[test]
fn a_node_added_after_a_provider_leaves_the_provider_in_place() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 5);
    register_provider(dispatcher, 5, 5);

    // The next node takes slot 5 (bit 5), after the last node. The provider is not in the node
    // table, and its record covers the node's version.
    let (comp, pop, node5) = fixture_node_registration(dispatcher, 5);
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_node(comp, pop);
    stop_cheat_caller_address(dispatcher.contract_address);
    assert(dispatcher.get_node_index(node5) == 5, 'node takes slot 5');
    assert(dispatcher.get_total_nodes() == 6, 'nodes only');
    let payload = payload_for(dispatcher, 6, 8);
    assert_verifies(dispatcher, signed_attestation(payload, 0b111111 | provider_bit(5)));

    // A node bit past the last node is still a bad quorum.
    let hole = Attestation {
        payload,
        signature: SchnorrSignature {
            signature: 1, commitment: 0x1, signers_bitmap: 0b1111111 | provider_bit(5),
        },
    };
    assert_rejects(dispatcher, hole, verify_codes::R_BAD_QUORUM);
}

/// The running aggregate at index 0 covers the live node keys only: a provider change leaves it.
#[test]
fn the_aggregate_key_covers_nodes_only() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 3);
    let (nodes_x, nodes_y) = dispatcher.get_aggregate_key();

    register_provider(dispatcher, 1, 1);
    let (with_x, with_y) = dispatcher.get_aggregate_key();
    assert(with_x == nodes_x && with_y == nodes_y, 'provider not in the aggregate');

    remove_provider_as_admin(dispatcher, 1);
    let (back_x, back_y) = dispatcher.get_aggregate_key();
    assert(back_x == nodes_x && back_y == nodes_y, 'aggregate unchanged');
}

/// A slot held by three keys in turn: each version resolves the bit to the key that held the
/// slot then (the head for the latest key, the history walk for the older two), and a version
/// between two keys resolves it to none.
#[test]
fn each_version_uses_the_key_the_slot_held_then() {
    let dispatcher = deploy_at_fixture_time();
    register_fixture_nodes(dispatcher, 3);
    let mut held: Array<u32> = array![];
    let mut emptied: Array<u32> = array![];
    let key_slots: Array<u32> = array![1, 6, 9];
    let mut k: u32 = 0;
    while k < 3 {
        // Slot 1 takes the key `provider_key(key_slots[k])` under id 100 + k.
        let (comp, sk) = provider_key(*key_slots.at(k));
        let (px, py) = ec::decompress(@comp);
        let pop = super::support::sign(
            px, py, sk, super::support::provider_pop_digest(dispatcher.contract_address, @comp),
        );
        start_cheat_caller_address(dispatcher.contract_address, ADMIN());
        dispatcher.add_provider(1, comp, pop, 100 + k);
        stop_cheat_caller_address(dispatcher.contract_address);
        held.append(dispatcher.get_registry_version());
        remove_provider_as_admin(dispatcher, 1);
        emptied.append(dispatcher.get_registry_version());
        k += 1;
    }

    let mut k: u32 = 0;
    while k < 3 {
        let (known, id) = dispatcher.provider_id_at(*held.at(k), 1);
        assert(known && id == 100 + k, 'id at its version');
        let (known, _) = dispatcher.provider_id_at(*emptied.at(k), 1);
        assert(!known, 'empty after removal');

        let mut j: u32 = 0;
        while j < 3 {
            let attestation = super::support::signed_attestation_with_provider_key(
                payload_at(*held.at(k), 3, k.into()), 0b111 | provider_bit(1), *key_slots.at(j),
            );
            if j == k {
                assert_verifies(dispatcher, attestation);
            } else {
                assert_rejects(dispatcher, attestation, verify_codes::R_BAD_SIGNATURE);
            }
            j += 1;
        }
        let attestation = super::support::signed_attestation_with_provider_key(
            payload_at(*emptied.at(k), 3, k.into()), 0b111 | provider_bit(1), *key_slots.at(k),
        );
        assert_rejects(dispatcher, attestation, verify_codes::R_BAD_QUORUM);
        k += 1;
    }
}

fn payload_at(version: u32, signatures_required: u8, salt: u256) -> AttestationPayload {
    AttestationPayload {
        value: VALUE() + salt,
        source_id: SOURCE_ID(),
        registry_version: version,
        signatures_required,
        timestamp: TIMESTAMP,
    }
}

// ---------------------------------------------------------------------------
// verify_provenance
// ---------------------------------------------------------------------------

#[test]
fn provenance_names_the_provider_that_signed() {
    let dispatcher = deployed_with_vector_registry();
    let attestation = signed_attestation(
        payload_for(dispatcher, 5, 10), FIVE_NODES | provider_bit(1),
    );

    assert_provenance(dispatcher, attestation, ID_ONE, true, verify_codes::R_OK);
    assert_provenance(dispatcher, attestation, ID_TWO, false, verify_codes::R_PROVIDER_ABSENT);
    assert_provenance(dispatcher, attestation, 12345, false, verify_codes::R_PROVIDER_ABSENT);
}

#[test]
fn a_committee_only_attestation_has_no_provenance_for_any_id() {
    let dispatcher = deployed_with_vector_registry();
    let attestation = signed_attestation(payload_for(dispatcher, 5, 11), FIVE_NODES);
    assert_verifies(dispatcher, attestation);

    assert_provenance(dispatcher, attestation, ID_ONE, false, verify_codes::R_PROVIDER_ABSENT);
    assert_provenance(dispatcher, attestation, ID_TWO, false, verify_codes::R_PROVIDER_ABSENT);
    // Id 0 is an ordinary id, not what "no provider" looks like.
    assert_provenance(dispatcher, attestation, 0, false, verify_codes::R_PROVIDER_ABSENT);
}

#[test]
fn two_provider_bits_are_a_bad_quorum() {
    let dispatcher = deployed_with_vector_registry();
    let both = provider_bit(1) | provider_bit(2);

    // Validly signed over five nodes and both providers, at thresholds met and unmet: the cap is
    // checked before the threshold.
    let met = signed_attestation(payload_for(dispatcher, 5, 12), FIVE_NODES | both);
    assert_rejects(dispatcher, met, verify_codes::R_BAD_QUORUM);
    let unmet = signed_attestation(payload_for(dispatcher, 9, 21), FIVE_NODES | both);
    assert_rejects(dispatcher, unmet, verify_codes::R_BAD_QUORUM);
    let alone = signed_attestation(payload_for(dispatcher, 2, 22), both);
    assert_rejects(dispatcher, alone, verify_codes::R_BAD_QUORUM);

    // The verifier's code passes through provenance, for every id.
    assert_provenance(dispatcher, met, ID_ONE, false, verify_codes::R_BAD_QUORUM);
    assert_provenance(dispatcher, met, ID_TWO, false, verify_codes::R_BAD_QUORUM);

    // Either provider alone with four nodes is a provider round of five.
    let one = signed_attestation(payload_for(dispatcher, 5, 23), 0x78 | provider_bit(1));
    assert_provenance(dispatcher, one, ID_ONE, true, verify_codes::R_OK);
    let two = signed_attestation(payload_for(dispatcher, 5, 24), 0x78 | provider_bit(2));
    assert_provenance(dispatcher, two, ID_TWO, true, verify_codes::R_OK);
    assert_provenance(dispatcher, two, ID_ONE, false, verify_codes::R_PROVIDER_ABSENT);
}

#[test]
fn a_provider_in_the_high_word_is_found() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 5);
    register_provider(dispatcher, 1, 1);
    register_provider(dispatcher, 191, 9191);

    let attestation = signed_attestation(
        payload_for(dispatcher, 5, 13), 0b11111 | provider_bit(191),
    );
    assert_provenance(dispatcher, attestation, 9191, true, verify_codes::R_OK);
    assert_provenance(dispatcher, attestation, 1, false, verify_codes::R_PROVIDER_ABSENT);

    // Bit 64 + 64 = 128 is the first bit of the high word; bit 127 is the last of the low word.
    register_provider(dispatcher, 64, 64);
    register_provider(dispatcher, 63, 63);
    let low_edge = signed_attestation(payload_for(dispatcher, 5, 14), 0b1111 | provider_bit(63));
    assert_provenance(dispatcher, low_edge, 63, true, verify_codes::R_OK);
    assert_provenance(dispatcher, low_edge, 64, false, verify_codes::R_PROVIDER_ABSENT);
    let high_edge = signed_attestation(payload_for(dispatcher, 5, 25), 0b1111 | provider_bit(64));
    assert_provenance(dispatcher, high_edge, 64, true, verify_codes::R_OK);
    assert_provenance(dispatcher, high_edge, 63, false, verify_codes::R_PROVIDER_ABSENT);
}

#[test]
fn a_provider_bit_never_rescues_a_rejected_attestation() {
    let dispatcher = deployed_with_vector_registry();

    // Provider bit alone against a threshold of two: one signer, whoever signed.
    let alone = signed_attestation(payload_for(dispatcher, 2, 15), provider_bit(1));
    assert_provenance(dispatcher, alone, ID_ONE, false, verify_codes::R_MALFORMED);

    // A tampered value fails the signature, provider bit or not.
    let mut tampered = signed_attestation(
        payload_for(dispatcher, 5, 16), FIVE_NODES | provider_bit(1),
    );
    tampered.payload.value = tampered.payload.value + 1;
    assert_provenance(dispatcher, tampered, ID_ONE, false, verify_codes::R_BAD_SIGNATURE);

    // An unknown registry version.
    let mut stale_version = signed_attestation(
        payload_for(dispatcher, 5, 17), FIVE_NODES | provider_bit(1),
    );
    stale_version.payload.registry_version = 9999;
    assert_provenance(
        dispatcher, stale_version, ID_ONE, false, verify_codes::R_BAD_REGISTRY_VERSION,
    );
}

/// After removal the key stays in the table of the version it signed under, and the id map
/// outlives it, so an attestation within the grace window still names the provider.
#[test]
fn a_removed_provider_is_still_named_by_an_attestation_at_its_version() {
    let dispatcher = deployed_with_vector_registry();
    let attestation = signed_attestation(
        payload_for(dispatcher, 5, 18), FIVE_NODES | provider_bit(1),
    );

    remove_provider_as_admin(dispatcher, 1);

    assert_provenance(dispatcher, attestation, ID_ONE, true, verify_codes::R_OK);
}

/// A new key in the same slot is a different provider, and an attestation names the key of its
/// own version: the replacement's id does not match an attestation the old key signed.
#[test]
fn a_replaced_slot_follows_the_version_not_the_live_table() {
    let dispatcher = deployed_with_vector_registry();
    let old_key = signed_attestation(payload_for(dispatcher, 5, 19), FIVE_NODES | provider_bit(1));

    remove_provider_as_admin(dispatcher, 1);
    // Slot 6's key goes into slot 1; the Cairo signer addresses it by its own slot, so the
    // attestation below is signed for slot 6 and placed in bit 65 by the registry only.
    let (comp, sk) = provider_key(6);
    let (px, py) = ec::decompress(@comp);
    let pop = super::support::sign(
        px, py, sk, super::support::provider_pop_digest(dispatcher.contract_address, @comp),
    );
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_provider(1, comp, pop, 300);
    stop_cheat_caller_address(dispatcher.contract_address);

    assert_provenance(dispatcher, old_key, ID_ONE, true, verify_codes::R_OK);
    assert_provenance(dispatcher, old_key, 300, false, verify_codes::R_PROVIDER_ABSENT);
}

// ---------------------------------------------------------------------------
// provider_id_at
// ---------------------------------------------------------------------------

#[test]
fn provider_id_at_reads_the_slot_of_the_named_version() {
    let dispatcher = deploy();
    register_fixture_nodes(dispatcher, 2);
    register_provider(dispatcher, 1, 7);
    let with_seven = dispatcher.get_registry_version();
    remove_provider_as_admin(dispatcher, 1);
    let empty = dispatcher.get_registry_version();
    let (comp, sk) = provider_key(9);
    let (px, py) = ec::decompress(@comp);
    let pop = super::support::sign(
        px, py, sk, super::support::provider_pop_digest(dispatcher.contract_address, @comp),
    );
    start_cheat_caller_address(dispatcher.contract_address, ADMIN());
    dispatcher.add_provider(1, comp, pop, 11);
    stop_cheat_caller_address(dispatcher.contract_address);
    let with_eleven = dispatcher.get_registry_version();

    assert(dispatcher.provider_id_at(with_seven, 1) == (true, 7), 'seven at its version');
    assert(dispatcher.provider_id_at(empty, 1) == (false, 0), 'a hole');
    assert(dispatcher.provider_id_at(with_eleven, 1) == (true, 11), 'eleven at its version');
    // The reserved slot 0, a slot past the table, the last slot, and version 0.
    assert(dispatcher.provider_id_at(with_eleven, 0) == (false, 0), 'slot 0');
    assert(dispatcher.provider_id_at(with_eleven, 2) == (false, 0), 'past the table');
    assert(dispatcher.provider_id_at(with_eleven, 191) == (false, 0), 'last slot');
    assert(dispatcher.provider_id_at(0, 1) == (false, 0), 'genesis');
}

#[test]
#[should_panic(expected: ('Invalid registry version',))]
fn provider_id_at_rejects_an_unknown_version() {
    let dispatcher = deploy();
    dispatcher.provider_id_at(1, 1);
}

#[test]
#[should_panic(expected: ('Invalid provider slot',))]
fn provider_id_at_rejects_a_slot_past_the_bitmap() {
    let dispatcher = deploy();
    dispatcher.provider_id_at(0, 192);
}
