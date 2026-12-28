//! The mirror half of the contract: who may move it, with what, and what it keeps.

use snforge_std::{
    EventSpyAssertionsTrait, spy_events, start_cheat_block_timestamp_global,
    start_cheat_caller_address,
};
use starknet::storage_access::StorePacking;
use verifier::constants::CURVE_ORDER_Q;
use verifier::interface::{
    IRegistryMirrorDispatcherTrait, IRegistryMirrorSafeDispatcherTrait, IVerifierDispatcherTrait,
    IVerifierSafeDispatcher, IVerifierSafeDispatcherTrait, MirrorConfig, PublicKey,
};
use verifier::verifier::Verifier;
use verifier::verifier::Verifier::{
    ProviderRecord, ProviderRecordPacking, RegistryEntry, RegistryEntryPacking,
};
use verifier::verify_codes::{R_BAD_QUORUM, R_BAD_SIGNATURE, R_MALFORMED, R_OK};
use verifier::{registry_sync, secp256k1_utils as ec};
use super::support::{
    BASE_TIME, MOLPHA_KEY, Mirror, PROVIDER_ID, PROVIDER_KEY, SOURCE, add_entry, addmod, advance,
    aggregate_secret, assert_code, attest, attest_with, config, deploy, deploy_as, entries,
    next_version, node_attestation, node_secret, payload, preimage, provider_payload,
    provider_secret, public_key, registry, revoke_entry, round, state, test_secret, try_deploy,
};

const EMPTY: PublicKey = PublicKey { x: 0, y: 0 };
const REJECTED: felt252 = 'AttestationRejected';

fn assert_refused(
    mirror: Mirror,
    before: (u32, u256, u32, u32, u256),
    result: Result<(), Array<felt252>>,
    expected: Array<felt252>,
) {
    match result {
        Result::Ok(()) => core::panic_with_felt252(*expected.at(0)),
        Result::Err(error) => {
            // The dispatcher appends 'ENTRYPOINT_FAILED'.
            assert(error.span().slice(0, expected.len()) == expected.span(), *expected.at(0));
        },
    }
    assert(state(mirror) == before, 'a refusal changes nothing');
}

// ---- Constructor ----

#[test]
fn the_constructor_fixes_its_configuration() {
    let mirror = deploy(8);
    assert(mirror.sync.get_mirror_config() == config(), 'config');
    assert(mirror.verifier.get_registry_version() == 1, 'version');
    let (entries, _) = mirror.sync.get_provider_log();
    assert(entries == 2, 'entries');
}

#[test]
fn the_constructor_refuses_a_bad_configuration() {
    let c = config();
    for bad in array![
        MirrorConfig { registry_source_id: 0, ..c },
        MirrorConfig { provider_log_source_id: 0, ..c },
        MirrorConfig { provider_log_source_id: c.registry_source_id, ..c },
        MirrorConfig { max_age: 0, ..c },
    ]
        .span() {
        let error = try_deploy(*bad, @registry(3), @entries()).unwrap_err();
        assert(*error.at(0) == 'InvalidConfig', 'config');
    }
}

#[test]
fn the_constructor_refuses_a_bad_registry() {
    let mut low = registry(3);
    low.min_signatures = 2;
    let error = try_deploy(config(), @low, @entries()).unwrap_err();
    assert(*error.at(0) == 'MinSignaturesTooLow', 'minimum');

    let mut long = registry(1);
    while long.node_keys.len() < 65 {
        long.node_keys.append(EMPTY);
    }
    let error = try_deploy(config(), @long, @entries()).unwrap_err();
    assert(*error.at(0) == 'InvalidNodeTable', 'table');
}

/// How many empty slots the caller writes out does not matter, only where the keys are.
#[test]
fn the_constructor_pads_and_trims_the_node_table() {
    let short = deploy_as(config(), @registry(5), @entries());
    let mut padded = registry(5);
    while padded.node_keys.len() < 64 {
        padded.node_keys.append(EMPTY);
    }
    let long = deploy_as(config(), @padded, @entries());
    assert(state(short) == state(long), 'same state');
    assert(long.verifier.get_total_nodes() == 5, 'five slots');
}

/// Fewer than three live nodes can sign nothing, so such a mirror stays where it is.
#[test]
#[feature("safe_dispatcher")]
fn a_mirror_without_three_nodes_cannot_sync() {
    for nodes in array![0_u32, 2].span() {
        let mirror = deploy(*nodes);
        let (bytes, root) = next_version(mirror, BASE_TIME, 3, array![(2, public_key(5))].span());
        let before = state(mirror);
        for bits in array![0b11_u64, 0b111].span() {
            assert_refused(
                mirror,
                before,
                mirror
                    .safe
                    .sync_nodes(
                        node_attestation(root, 2, BASE_TIME, *bits, MOLPHA_KEY),
                        array![bytes.clone()],
                    ),
                array!['BelowSyncFloor'],
            );
        }
    }
}

// ---- Who and what ----

#[test]
fn anyone_may_sync() {
    let mirror = deploy(8);
    start_cheat_caller_address(mirror.address, 'a stranger'.try_into().unwrap());
    let mut spy = spy_events();
    let (bytes, root) = next_version(mirror, BASE_TIME, 4, array![(8, public_key(9))].span());
    mirror.sync.sync_nodes(node_attestation(root, 2, BASE_TIME, 0xff, MOLPHA_KEY), array![bytes]);
    assert(mirror.verifier.get_registry_version() == 2, 'version');
    assert(mirror.verifier.get_registry_root(2) == root, 'root');

    let end = BASE_TIME + 9;
    let batch = array![add_entry(3, BASE_TIME, 9, public_key(77)), revoke_entry(PROVIDER_KEY, end)];
    let p = super::support::provider_payload(mirror, BASE_TIME, @batch);
    let mut p4 = p;
    p4.signatures_required = 4;
    mirror.sync.sync_providers(attest(p4, 0xff, MOLPHA_KEY), batch);
    assert(mirror.sync.get_provider_log() == (4, p.value), 'log');

    spy
        .assert_emitted(
            @array![
                (
                    mirror.address,
                    Verifier::Event::RegistryAdvanced(
                        Verifier::RegistryAdvanced {
                            registry_version: 2, root, published_at: BASE_TIME,
                        },
                    ),
                ),
                (
                    mirror.address,
                    Verifier::Event::ProviderKeyAdded(
                        Verifier::ProviderKeyAdded {
                            key_id: 3, member_id: 9, active_from: BASE_TIME,
                        },
                    ),
                ),
                (
                    mirror.address,
                    Verifier::Event::ProviderKeyRevoked(
                        Verifier::ProviderKeyRevoked {
                            key_id: PROVIDER_KEY, member_id: PROVIDER_ID, revoked_at: end,
                        },
                    ),
                ),
                (
                    mirror.address,
                    Verifier::Event::ProviderLogAdvanced(
                        Verifier::ProviderLogAdvanced { entries: 4, root: p.value },
                    ),
                ),
            ],
        );
}

/// The attack the "keys held before" rule exists for. The attacker puts a node key in the batch
/// that cancels the honest signers' keys, so the sum is a key only the attacker knows.
#[test]
#[feature("safe_dispatcher")]
fn a_rogue_node_key_in_the_batch_cannot_sign_for_it() {
    let mirror = deploy(8);
    let alone: u256 = 424242;
    let honest = aggregate_secret(0xff, MOLPHA_KEY);
    let rogue = public_key(addmod(alone, CURVE_ORDER_Q() - honest));
    let (bytes, root) = next_version(mirror, BASE_TIME, 3, array![(8, rogue)].span());
    let p = node_attestation(root, 2, BASE_TIME, 0xff, MOLPHA_KEY).payload;
    let before = state(mirror);

    // The forgery is a real signature for the sum with the rogue key in it.
    let forged = attest_with(p, 0x1ff, MOLPHA_KEY, alone);
    assert_refused(
        mirror,
        before,
        mirror.safe.sync_nodes(forged, array![bytes.clone()]),
        array![REJECTED, R_BAD_QUORUM.into()],
    );
    // Naming only the honest nodes does not help: their real keys do not sum to the attacker's.
    let forged = attest_with(p, 0xff, MOLPHA_KEY, alone);
    assert_refused(
        mirror,
        before,
        mirror.safe.sync_nodes(forged, array![bytes]),
        array![REJECTED, R_BAD_SIGNATURE.into()],
    );
}

/// The same with a key the batch replaces, and with a provider key: a batch cannot bring the Molpha
/// key that signs it.
#[test]
#[feature("safe_dispatcher")]
fn a_rogue_key_cannot_replace_a_signer() {
    let mirror = deploy(8);
    let alone: u256 = 424242;
    let before = state(mirror);

    let others = aggregate_secret(0x7f, MOLPHA_KEY);
    let rogue = public_key(addmod(alone, CURVE_ORDER_Q() - others));
    let (bytes, root) = next_version(mirror, BASE_TIME, 3, array![(7, rogue)].span());
    let p = node_attestation(root, 2, BASE_TIME, 0xff, MOLPHA_KEY).payload;
    assert_refused(
        mirror,
        before,
        mirror.safe.sync_nodes(attest_with(p, 0xff, MOLPHA_KEY, alone), array![bytes]),
        array![REJECTED, R_BAD_SIGNATURE.into()],
    );

    let rogue = public_key(addmod(alone, CURVE_ORDER_Q() - aggregate_secret(0xff, 0)));
    let batch = array![add_entry(3, BASE_TIME, 0, rogue)];
    let p = provider_payload(mirror, BASE_TIME, @batch);
    assert_refused(
        mirror,
        before,
        mirror.safe.sync_providers(attest_with(p, 0xff, 3, alone), batch),
        array![REJECTED, R_BAD_QUORUM.into()],
    );
}

/// A removed node cannot sign its own removal, and a replaced one not its replacement.
#[test]
#[feature("safe_dispatcher")]
fn a_node_the_batch_changes_may_not_sign() {
    let mirror = deploy(8);
    let before = state(mirror);
    for key in array![EMPTY, public_key(99)].span() {
        let (bytes, root) = next_version(mirror, BASE_TIME, 3, array![(3, *key)].span());
        let att = node_attestation(root, 2, BASE_TIME, 0xff, MOLPHA_KEY);
        assert_refused(
            mirror, before, mirror.safe.sync_nodes(att, array![bytes]), array!['SignerNotShared'],
        );
    }
    advance(mirror, BASE_TIME, 3, array![(3, EMPTY)].span(), 0b11110111);
    let removed = public_key(node_secret(3));
    assert(!mirror.verifier.is_node(ec::point_eth_address(removed.x, removed.y)), 'removed');
}

/// Eight live nodes need five signers: `2f + 1` with `f = 2`.
#[test]
#[feature("safe_dispatcher")]
fn a_batch_needs_the_floor_and_the_molpha_signer() {
    let mirror = deploy(8);
    let before = state(mirror);
    let (bytes, root) = next_version(mirror, BASE_TIME, 4, array![].span());
    let att = |bits: u64, key: u32| {
        node_attestation(root, 2, BASE_TIME, bits, key)
    };
    let refuse = |a, reason| {
        assert_refused(
            mirror, before, mirror.safe.sync_nodes(a, array![bytes.clone()]), array![reason],
        )
    };
    refuse(att(0b1111, MOLPHA_KEY), 'BelowSyncFloor');
    refuse(att(0xff, 0), 'MolphaSignatureMissing');
    refuse(att(0xff, PROVIDER_KEY), 'MolphaSignatureMissing');
    // An unknown key reads as member 0, and is refused as unknown.
    assert_refused(
        mirror,
        before,
        mirror.safe.sync_nodes(att(0xff, 9), array![bytes.clone()]),
        array![REJECTED, R_BAD_QUORUM.into()],
    );
    let mut none = att(0xff, MOLPHA_KEY);
    none.signature.signature = 0;
    assert_refused(
        mirror,
        before,
        mirror.safe.sync_nodes(none, array![bytes.clone()]),
        array![REJECTED, R_MALFORMED.into()],
    );

    let batch = array![add_entry(3, BASE_TIME, 9, public_key(77))];
    let p = provider_payload(mirror, BASE_TIME, @batch);
    for (bits, key, reason) in array![
        (0b1111_u64, MOLPHA_KEY, 'BelowSyncFloor'), (0xff, PROVIDER_KEY, 'MolphaSignatureMissing'),
    ]
        .span() {
        assert_refused(
            mirror,
            before,
            mirror.safe.sync_providers(attest(p, *bits, *key), batch.clone()),
            array![*reason],
        );
    }

    mirror.sync.sync_nodes(att(0b11111, MOLPHA_KEY), array![bytes]);
}

/// An attestation made for one kind of batch is no use for the other, nor is an ordinary round.
#[test]
#[feature("safe_dispatcher")]
fn each_sync_takes_only_its_own_source() {
    let mirror = deploy(8);
    let before = state(mirror);
    let (bytes, root) = next_version(mirror, BASE_TIME, 4, array![].span());
    let batch = array![add_entry(3, BASE_TIME, 9, public_key(77))];
    let nodes = node_attestation(root, 2, BASE_TIME, 0xff, MOLPHA_KEY);
    let providers = attest(provider_payload(mirror, BASE_TIME, @batch), 0xff, MOLPHA_KEY);
    let mut ordinary = nodes.payload;
    ordinary.source_id = SOURCE;

    let wrong = array!['WrongSource'];
    assert_refused(
        mirror, before, mirror.safe.sync_nodes(providers, array![bytes.clone()]), wrong.clone(),
    );
    assert_refused(mirror, before, mirror.safe.sync_providers(nodes, batch), wrong.clone());
    assert_refused(
        mirror,
        before,
        mirror.safe.sync_nodes(attest(ordinary, 0xff, MOLPHA_KEY), array![bytes]),
        wrong,
    );
}

#[test]
#[feature("safe_dispatcher")]
fn an_old_attestation_cannot_sync() {
    let mirror = deploy(8);
    let before = state(mirror);
    let (bytes, root) = next_version(mirror, BASE_TIME, 4, array![].span());
    let att = node_attestation(root, 2, BASE_TIME, 0xff, MOLPHA_KEY);
    start_cheat_block_timestamp_global(BASE_TIME + 3601);
    assert_refused(
        mirror,
        before,
        mirror.safe.sync_nodes(att, array![bytes.clone()]),
        array!['AttestationTooOld'],
    );
    start_cheat_block_timestamp_global(BASE_TIME - 1);
    assert_refused(
        mirror,
        before,
        mirror.safe.sync_nodes(att, array![bytes.clone()]),
        array!['AttestationFromFuture'],
    );
    start_cheat_block_timestamp_global(BASE_TIME + 3600);
    mirror.sync.sync_nodes(att, array![bytes]);
}

#[test]
#[feature("safe_dispatcher")]
fn a_batch_applies_once() {
    let mirror = deploy(8);
    let (bytes, root) = next_version(mirror, BASE_TIME, 4, array![].span());
    let att = node_attestation(root, 2, BASE_TIME, 0xff, MOLPHA_KEY);
    mirror.sync.sync_nodes(att, array![bytes.clone()]);
    let batch = array![add_entry(3, BASE_TIME, 9, public_key(77))];
    let mut p = provider_payload(mirror, BASE_TIME, @batch);
    p.signatures_required = 4;
    let providers = attest(p, 0xff, MOLPHA_KEY);
    mirror.sync.sync_providers(providers, batch.clone());

    let before = state(mirror);
    assert_refused(
        mirror, before, mirror.safe.sync_nodes(att, array![bytes]), array!['VersionNotNext'],
    );
    assert_refused(mirror, before, mirror.safe.sync_nodes(att, array![]), array!['EmptyBatch']);
    assert_refused(
        mirror, before, mirror.safe.sync_providers(providers, batch), array!['KeyIdNotNext'],
    );
    assert_refused(
        mirror, before, mirror.safe.sync_providers(providers, array![]), array!['EmptyBatch'],
    );
}

/// What the attestation says is what the batch has to lead to.
#[test]
#[feature("safe_dispatcher")]
fn the_batch_must_lead_to_the_attested_root() {
    let mirror = deploy(8);
    let before = state(mirror);
    let (_, root) = next_version(mirror, BASE_TIME, 4, array![(8, public_key(5))].span());
    let other = preimage(2, BASE_TIME, 4, array![(8, public_key(6))].span());
    assert_refused(
        mirror,
        before,
        mirror
            .safe
            .sync_nodes(
                node_attestation(root, 2, BASE_TIME, 0xff, MOLPHA_KEY), array![other.clone()],
            ),
        array!['RootMismatch'],
    );
    assert_refused(
        mirror,
        before,
        mirror
            .safe
            .sync_nodes(node_attestation(root, 3, BASE_TIME, 0xff, MOLPHA_KEY), array![other]),
        array!['WrongVersion'],
    );
    let batch = array![add_entry(3, BASE_TIME, 9, public_key(77))];
    let p = provider_payload(mirror, BASE_TIME, @batch);
    assert_refused(
        mirror,
        before,
        mirror
            .safe
            .sync_providers(
                attest(p, 0xff, MOLPHA_KEY), array![add_entry(3, BASE_TIME, 0, public_key(77))],
            ),
        array!['RootMismatch'],
    );
    assert(mirror.verifier.provider_of(3) == (false, 0), 'nothing kept');
}

// ---- What it keeps ----

/// Holes and trims: a node keeps its slot whatever happens to the others.
#[test]
fn slots_are_stable() {
    let mirror = deploy(8);
    advance(mirror, BASE_TIME, 3, array![(7, EMPTY)].span(), 0x7f);
    assert(mirror.verifier.get_total_nodes() == 7, 'trailing slots are trimmed');
    advance(mirror, BASE_TIME, 3, array![(2, EMPTY)].span(), 0b1111011);
    assert(mirror.verifier.get_total_nodes() == 7, 'holes are kept');
    advance(
        mirror,
        BASE_TIME,
        3,
        array![(2, public_key(node_secret(2))), (7, public_key(node_secret(7)))].span(),
        0b1111011,
    );
    let mut p = payload(8);
    p.registry_version = 4;
    assert_code(mirror, attest(p, 0xff, 0), R_OK, 'all eight again');
    p.registry_version = 3;
    p.signatures_required = 3;
    assert_code(mirror, attest(p, 0b111, 0), R_BAD_QUORUM, 'the hole of version 3');
}

/// A new Molpha key is taken with the old one, and can then sign for the old one's end.
#[test]
#[feature("safe_dispatcher")]
fn rotating_the_molpha_signer() {
    let mirror = deploy(8);
    let next: u32 = 3;
    let batch = array![add_entry(next, BASE_TIME, 0, public_key(provider_secret(next)))];
    mirror
        .sync
        .sync_providers(
            attest(provider_payload(mirror, BASE_TIME, @batch), 0xff, MOLPHA_KEY), batch,
        );
    let now = BASE_TIME + 10;
    start_cheat_block_timestamp_global(now);
    let batch = array![revoke_entry(MOLPHA_KEY, now)];
    mirror.sync.sync_providers(attest(provider_payload(mirror, now, @batch), 0xff, next), batch);

    let mut p = payload(3);
    p.timestamp = now * 1000;
    assert_code(mirror, attest(p, 0xff, MOLPHA_KEY), R_BAD_QUORUM, 'old key');
    assert_code(mirror, attest(p, 0xff, next), R_OK, 'new key');

    // The last one stays: without it no batch could ever be signed again.
    let before = state(mirror);
    let batch = array![revoke_entry(next, now)];
    let att = attest(provider_payload(mirror, now, @batch), 0xff, next);
    assert_refused(
        mirror, before, mirror.safe.sync_providers(att, batch), array!['MolphaSignerMissing'],
    );
}

/// Entries that fail take the whole batch with them.
#[test]
#[feature("safe_dispatcher")]
fn a_provider_batch_is_all_or_nothing() {
    let mirror = deploy(8);
    let before = state(mirror);
    let batch = array![
        add_entry(3, BASE_TIME, 9, public_key(77)), add_entry(5, BASE_TIME, 9, public_key(78)),
    ];
    let att = attest(provider_payload(mirror, BASE_TIME, @batch), 0xff, MOLPHA_KEY);
    assert_refused(mirror, before, mirror.safe.sync_providers(att, batch), array!['KeyIdNotNext']);
    assert(mirror.verifier.provider_of(3) == (false, 0), 'nothing kept');
}

/// The sync's own error for a key the curve refuses: the signature check never panics on it.
#[test]
#[feature("safe_dispatcher")]
fn a_node_that_is_no_point_only_spoils_its_own_rounds() {
    let mirror = deploy(8);
    advance(mirror, BASE_TIME, 3, array![(8, PublicKey { x: 5, y: 5 })].span(), 0xff);
    advance(mirror, BASE_TIME, 3, array![(8, EMPTY)].span(), 0xff);
    assert(mirror.verifier.get_total_nodes() == 8, 'and can be removed');
}

// ---- Views ----

#[test]
#[feature("safe_dispatcher")]
fn views() {
    let mirror = deploy(3);
    let v = mirror.verifier;
    let first = v.get_registry_root(1);
    let now = BASE_TIME + 50;
    start_cheat_block_timestamp_global(now);
    advance(mirror, now, 4, array![(5, public_key(test_secret(6)))].span(), 0b111);
    assert(v.get_registry_root(1) == first && v.get_registry_root(2) != first, 'roots');
    assert(v.get_min_signatures(1) == 3 && v.get_min_signatures(2) == 4, 'minimums');
    assert(v.get_activates_at(1) == (BASE_TIME, true), 'first');
    assert(v.get_activates_at(2) == (now, true), 'second');
    assert(v.get_activates_at(3) == (0, false), 'none');
    assert(v.get_node_key(1, 5) == EMPTY, 'slot 5 before');
    assert(v.get_node_key(2, 5) == public_key(test_secret(6)), 'slot 5 after');
    assert(v.get_node_key(2, 64) == EMPTY, 'past the last slot');
    assert(v.get_total_nodes() == 6, 'slots');

    for slot in array![0_u32, 1, 2, 5].span() {
        let key = v.get_node_key(2, *slot);
        assert(v.is_node(ec::point_eth_address(key.x, key.y)), 'a node');
    }
    assert(!v.is_node(0), 'an empty slot is nobody');

    assert(v.provider_of(PROVIDER_KEY) == (true, PROVIDER_ID), 'provider');
    assert(v.provider_of(0) == (false, 0) && v.provider_of(9) == (false, 0), 'unknown');
    assert(
        v
            .get_provider_key(
                PROVIDER_KEY,
            ) == (PROVIDER_ID, BASE_TIME, 0, public_key(provider_secret(PROVIDER_KEY))),
        'provider key',
    );

    let safe = IVerifierSafeDispatcher { contract_address: mirror.address };
    assert(*safe.get_registry_root(3).unwrap_err().at(0) == 'InvalidRegistryVersion', 'root');
    assert(*safe.get_node_key(3, 0).unwrap_err().at(0) == 'InvalidRegistryVersion', 'key');
    assert(*safe.get_min_signatures(0).unwrap_err().at(0) == 'InvalidRegistryVersion', 'minimum');
    assert(*safe.get_provider_key(9).unwrap_err().at(0) == 'UnknownProviderKey', 'provider');
}

/// The extremes of every packed field come back as written.
#[test]
fn packed_records_keep_their_fields() {
    let max: u64 = 0xffffffffffffffff;
    for entry in array![
        RegistryEntry {
            exists: true,
            is_latest: true,
            slot_count: 64,
            live_nodes: 64,
            min_signatures: 255,
            published_at: max,
        },
        RegistryEntry {
            exists: true,
            is_latest: false,
            slot_count: 64,
            live_nodes: 0,
            min_signatures: 3,
            published_at: 0,
        },
        RegistryEntry {
            exists: false,
            is_latest: true,
            slot_count: 0,
            live_nodes: 64,
            min_signatures: 0,
            published_at: max,
        },
    ]
        .span() {
        let packed: u128 = StorePacking::pack(*entry);
        assert(StorePacking::unpack(packed) == *entry, 'registry entry');
    }
    for record in array![
        ProviderRecord { member_id: 0xffffffff, active_from: max, revoked_at: max },
        ProviderRecord { member_id: 0, active_from: 1, revoked_at: 0 },
        ProviderRecord { member_id: 1, active_from: 0, revoked_at: max },
    ]
        .span() {
        let packed: felt252 = StorePacking::pack(*record);
        assert(StorePacking::unpack(packed) == *record, 'provider record');
    }
    // An unwritten entry has no version and no key.
    let nothing: RegistryEntry = StorePacking::unpack(0_u128);
    assert(!nothing.exists, 'no entry');
    assert(round(3, 7, 0).signature.provider_key_id == 0, 'no provider');
    assert(registry_sync::is_empty(EMPTY), 'empty');
}
