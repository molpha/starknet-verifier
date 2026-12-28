//! What `verify` accepts and which code it gives for everything else.

use snforge_std::{map_entry_address, start_cheat_block_timestamp_global, store};
use verifier::constants::{CURVE_ORDER_Q, FIELD_P};
use verifier::interface::{Attestation, IVerifierDispatcherTrait, PublicKey};
use verifier::verify_codes::{
    R_BAD_AGGREGATE, R_BAD_QUORUM, R_BAD_REGISTRY_VERSION, R_BAD_SIGNATURE, R_MALFORMED,
    R_NOT_YET_ACTIVE, R_OK, R_PROVIDER_ABSENT, R_STALE, R_VERSION_EXPIRED,
};
use super::support::{
    BASE_TIME, MOLPHA_KEY, Mirror, PROVIDER_ID, PROVIDER_KEY, advance, assert_code, attest, config,
    deploy, deploy_as, entries, node_secret, payload, public_key, registry, revoke_entry, round,
    test_secret,
};

const EMPTY: PublicKey = PublicKey { x: 0, y: 0 };

// ---- Quorum ----

#[test]
fn any_quorum_of_live_nodes() {
    let mirror = deploy(8);
    assert_code(mirror, round(3, 0b111, 0), R_OK, 'exactly the required');
    assert_code(mirror, round(3, 0b10101000, 0), R_OK, 'any live nodes');
    assert_code(mirror, round(3, 0xff, 0), R_OK, 'more than required');
    assert_code(mirror, round(8, 0xff, 0), R_OK, 'all of them');
    assert_code(mirror, round(4, 0b111, 0), R_MALFORMED, 'too few');
    assert_code(mirror, round(255, 0xff, MOLPHA_KEY), R_MALFORMED, 'far too few');
}

#[test]
fn the_provider_counts_as_one_signer() {
    let mirror = deploy(8);
    assert_code(mirror, round(4, 0b111, PROVIDER_KEY), R_OK, 'three nodes and a provider');
    assert_code(mirror, round(5, 0b111, PROVIDER_KEY), R_MALFORMED, 'not two');
    let mut alone = round(3, 0b111, PROVIDER_KEY);
    alone.signature.node_bitmap = 0;
    assert_code(mirror, alone, R_MALFORMED, 'no node');
}

#[test]
fn a_bit_without_a_node_is_bad_quorum() {
    let mirror = deploy(8);
    assert_code(mirror, round(3, 0b100000111, 0), R_BAD_QUORUM, 'after the last slot');
    assert_code(mirror, round(3, 0x8000000000000003, 0), R_BAD_QUORUM, 'bit 63');
    advance(mirror, BASE_TIME, 3, array![(2, EMPTY)].span(), 0b11111011);
    let mut p = payload(3);
    p.registry_version = 2;
    assert_code(mirror, attest(p, 0b111, 0), R_BAD_QUORUM, 'a hole');
    assert_code(mirror, attest(p, 0b1011, 0), R_OK, 'around the hole');
}

#[test]
fn all_64_nodes() {
    let mirror = deploy(64);
    assert(mirror.verifier.get_total_nodes() == 64, '64 slots');
    assert_code(mirror, round(64, 0xffffffffffffffff, 0), R_OK, 'nodes');
    assert_code(mirror, round(65, 0xffffffffffffffff, PROVIDER_KEY), R_OK, 'and the provider');
}

#[test]
fn below_the_versions_minimum_is_bad_quorum() {
    let mut initial = registry(8);
    initial.min_signatures = 5;
    start_cheat_block_timestamp_global(BASE_TIME);
    let mirror = deploy_as(config(), @initial, @entries());
    assert_code(mirror, round(4, 0xff, 0), R_BAD_QUORUM, 'four');
    assert_code(mirror, round(5, 0xff, 0), R_OK, 'five');
    assert_code(mirror, round(0, 0xff, 0), R_MALFORMED, 'zero');
}

// ---- Versions ----

#[test]
fn an_unknown_version() {
    let mirror = deploy(8);
    for version in array![0_u32, 2, 0xffffffff].span() {
        let mut p = payload(3);
        p.registry_version = *version;
        assert_code(mirror, attest(p, 7, 0), R_BAD_REGISTRY_VERSION, 'version');
    }
}

/// A version accepts rounds from its publish time to 600 seconds after the next one's, both
/// included. The milliseconds do not count.
#[test]
fn the_window_of_a_superseded_version() {
    let mirror = deploy(8);
    let at = |ms: u64| -> Attestation {
        let mut p = payload(3);
        p.timestamp = ms;
        attest(p, 7, 0)
    };
    assert_code(mirror, at(BASE_TIME * 1000 - 1), R_NOT_YET_ACTIVE, 'before it');
    assert_code(mirror, at(BASE_TIME * 1000), R_OK, 'its first moment');
    assert_code(mirror, at((BASE_TIME + 1000000) * 1000), R_OK, 'the newest has no end');

    let next = BASE_TIME + 5000;
    start_cheat_block_timestamp_global(next);
    advance(mirror, next, 4, array![].span(), 0xff);
    assert_code(mirror, at((next + 600) * 1000 + 999), R_OK, 'its last moment');
    assert_code(mirror, at((next + 601) * 1000), R_VERSION_EXPIRED, 'after it');
    assert_code(mirror, at(0xffffffffffffffff), R_VERSION_EXPIRED, 'the last timestamp');
    assert_code(mirror, at(BASE_TIME * 1000), R_OK, 'an old round stays valid');

    let mut p = payload(4);
    p.registry_version = 2;
    p.timestamp = next * 1000 - 1;
    assert_code(mirror, attest(p, 15, 0), R_NOT_YET_ACTIVE, 'the next starts later');
}

/// A slot that changes keys twice: every version keeps the key it had.
#[test]
fn each_version_uses_its_own_keys() {
    let mirror = deploy(8);
    let keys = array![node_secret(0), test_secret(501), test_secret(502)];
    advance(mirror, BASE_TIME, 3, array![(0, public_key(*keys.at(1)))].span(), 0xfe);
    advance(mirror, BASE_TIME, 4, array![].span(), 0xfe);
    advance(mirror, BASE_TIME, 3, array![(0, public_key(*keys.at(2)))].span(), 0xfe);

    let holder = array![0_u32, 1, 1, 2]; // of versions 1 to 4
    let mut version: u32 = 1;
    while version <= 4 {
        let own = *holder.at(version - 1);
        assert(mirror.verifier.get_node_key(version, 0) == public_key(*keys.at(own)), 'stored key');
        let mut i: u32 = 0;
        while i < 3 {
            let mut p = payload(4);
            p.registry_version = version;
            let secret = super::support::addmod(
                *keys.at(i), super::support::aggregate_secret(0b1110, 0),
            );
            let expected = if i == own {
                R_OK
            } else {
                R_BAD_SIGNATURE
            };
            assert_code(
                mirror, super::support::attest_with(p, 0b1111, 0, secret), expected, 'signer',
            );
            i += 1;
        }
        version += 1;
    }
}

// ---- Provider keys ----

#[test]
fn a_provider_key_is_valid_inside_its_active_time_only() {
    let end = BASE_TIME + 100;
    let mut log = entries();
    log.append(revoke_entry(PROVIDER_KEY, end));
    start_cheat_block_timestamp_global(BASE_TIME);
    let mut initial = registry(4);
    initial.published_at = BASE_TIME - 1000;
    let mirror = deploy_as(config(), @initial, @log);
    let at = |ms: u64| -> Attestation {
        let mut p = payload(3);
        p.timestamp = ms;
        attest(p, 7, PROVIDER_KEY)
    };
    assert_code(mirror, at(BASE_TIME * 1000 - 1), R_BAD_QUORUM, 'before');
    assert_code(mirror, at(BASE_TIME * 1000), R_OK, 'from');
    assert_code(mirror, at(end * 1000 - 1), R_OK, 'to');
    assert_code(mirror, at(end * 1000), R_BAD_QUORUM, 'after');
}

#[test]
fn an_unknown_provider_key_is_bad_quorum() {
    let mirror = deploy(4);
    assert_code(mirror, round(3, 7, 3), R_BAD_QUORUM, 'the next id');
    let mut last = round(3, 7, 3);
    last.signature.provider_key_id = 0xffffffff;
    assert_code(mirror, last, R_BAD_QUORUM, 'the last id');
}

#[test]
fn provenance_names_one_provider() {
    let mirror = deploy(4);
    let signed = round(3, 7, PROVIDER_KEY);
    let by_molpha = round(3, 7, MOLPHA_KEY);
    let by_nobody = round(3, 7, 0);
    let v = mirror.verifier;
    assert(v.verify_provenance(signed, 0, PROVIDER_ID) == (true, R_OK), 'its own');
    assert(v.verify_provenance(signed, 0, 8) == (false, R_PROVIDER_ABSENT), 'another');
    assert(v.verify_provenance(signed, 0, 0) == (false, R_PROVIDER_ABSENT), 'not Molpha');
    assert(v.verify_provenance(by_molpha, 0, 0) == (true, R_OK), 'Molpha is member 0');
    // Unknown keys read as member 0, and "none" is key 0: neither may pass for the Molpha signer.
    assert(v.verify_provenance(by_nobody, 0, 0) == (false, R_PROVIDER_ABSENT), 'nobody');
    let mut bad = signed;
    bad.payload.value += 1;
    assert(v.verify_provenance(bad, 0, PROVIDER_ID) == (false, R_BAD_SIGNATURE), 'own code');
}

// ---- Freshness ----

#[test]
fn max_age() {
    let mirror = deploy(4);
    let att = round(3, 7, 0);
    let v = mirror.verifier;
    start_cheat_block_timestamp_global(BASE_TIME + 60);
    assert(v.verify(att, 60) == (true, R_OK), 'the limit is included');
    assert(v.verify(att, 59) == (false, R_STALE), 'older');
    assert(v.verify(att, 0) == (true, R_OK), 'no limit');

    start_cheat_block_timestamp_global(BASE_TIME - 1);
    assert(v.verify(att, 60) == (false, R_MALFORMED), 'from the future');
    assert(v.verify(att, 0) == (true, R_OK), 'no clock without a limit');

    let mut p = payload(3);
    p.timestamp += 999;
    start_cheat_block_timestamp_global(BASE_TIME);
    assert(v.verify(attest(p, 7, 0), 60) == (true, R_OK), 'the current second');
}

// ---- Signatures ----

#[test]
fn malformed_signatures() {
    let mirror = deploy(4);
    let good = round(3, 7, 0);
    let q = CURVE_ORDER_Q();
    let max = u256 {
        low: 0xffffffffffffffffffffffffffffffff, high: 0xffffffffffffffffffffffffffffffff,
    };
    for s in array![0, q, q + 1, max].span() {
        let mut bad = good;
        bad.signature.signature = *s;
        assert_code(mirror, bad, R_MALFORMED, 'scalar');
    }
    // A felt252 is wider than an Ethereum address, and hashing an oversized one would panic.
    for c in array![0, 0x10000000000000000000000000000000000000000, -1].span() {
        let mut bad = good;
        bad.signature.commitment = *c;
        assert_code(mirror, bad, R_MALFORMED, 'commitment');
    }
    let mut bad = good;
    bad.signature.node_bitmap = 0;
    assert_code(mirror, bad, R_MALFORMED, 'bitmap');
    let mut bad = good;
    bad.signature.signature = q - 1;
    assert_code(mirror, bad, R_BAD_SIGNATURE, 'the largest scalar');
    let mut bad = good;
    bad.signature.commitment = 0xffffffffffffffffffffffffffffffffffffffff;
    assert_code(mirror, bad, R_BAD_SIGNATURE, 'the largest address');
}

/// Changing any signed field breaks the signature. The other checks still pass for each change.
#[test]
fn every_signed_field_is_bound() {
    let mirror = deploy(8);
    advance(mirror, BASE_TIME, 4, array![].span(), 0xff);
    let good = round(3, 0b1111, 0);
    assert_code(mirror, good, R_OK, 'as signed');

    let mut bad = good;
    bad.payload.value += 1;
    assert_code(mirror, bad, R_BAD_SIGNATURE, 'value');
    let mut bad = good;
    bad.payload.source_id += 1;
    assert_code(mirror, bad, R_BAD_SIGNATURE, 'source_id');
    let mut bad = good;
    bad.payload.signatures_required = 4;
    assert_code(mirror, bad, R_BAD_SIGNATURE, 'signatures_required');
    let mut bad = good;
    bad.payload.registry_version = 2;
    bad.payload.signatures_required = 4;
    assert_code(mirror, bad, R_BAD_SIGNATURE, 'registry_version');
    let mut bad = good;
    bad.payload.timestamp += 1;
    assert_code(mirror, bad, R_BAD_SIGNATURE, 'timestamp');
    let mut bad = good;
    bad.signature.node_bitmap = 0b10111;
    assert_code(mirror, bad, R_BAD_SIGNATURE, 'node_bitmap');
    let mut bad = good;
    bad.signature.provider_key_id = PROVIDER_KEY;
    assert_code(mirror, bad, R_BAD_SIGNATURE, 'provider_key_id');
}

// ---- Totality ----

/// Solana takes a key and its negation, since both have an owner. Their sum is no key at all.
#[test]
fn signers_that_cancel_out_are_a_code() {
    let mut initial = registry(3);
    let first = public_key(node_secret(0));
    initial
        .node_keys =
            array![
                first, PublicKey { x: first.x, y: FIELD_P() - first.y }, public_key(node_secret(2)),
                public_key(CURVE_ORDER_Q() - node_secret(2)),
            ];
    start_cheat_block_timestamp_global(BASE_TIME);
    let mirror = deploy_as(config(), @initial, @entries());
    assert_code(mirror, round(3, 0b1111, 0), R_BAD_AGGREGATE, 'nothing left');
    // The sum passes through infinity on its way to a real key.
    let secret = node_secret(2);
    assert_code(
        mirror, super::support::attest_with(payload(3), 0b0111, 0, secret), R_OK, 'something left',
    );
}

/// Solana stores no such key. If one got in, `verify` still answers.
#[test]
fn stored_keys_that_are_no_points_are_a_code() {
    let good = public_key(node_secret(2));
    for key in array![
        PublicKey { x: 5, y: 5 }, // not on the curve
        PublicKey { x: FIELD_P(), y: 1 },
        PublicKey { x: 1, y: FIELD_P() }, PublicKey { x: good.x + 0, y: good.y + 1 },
        PublicKey {
            x: u256 {
                low: 0xffffffffffffffffffffffffffffffff, high: 0xffffffffffffffffffffffffffffffff,
            },
            y: 0,
        },
    ]
        .span() {
        let mut initial = registry(2);
        initial.node_keys.append(*key);
        start_cheat_block_timestamp_global(BASE_TIME);
        let mirror = deploy_as(config(), @initial, @entries());
        assert_code(mirror, round(3, 0b111, 0), R_BAD_AGGREGATE, 'node');
        assert_code(mirror, round(3, 0b1111, 0), R_BAD_QUORUM, 'an empty slot comes first');
    }
}

#[test]
fn a_stored_provider_key_that_is_no_point_is_a_code() {
    let mirror = deploy(4);
    store(
        mirror.address,
        map_entry_address(selector!("provider_keys"), array![PROVIDER_KEY.into()].span()),
        array![5].span(),
    );
    assert_code(mirror, round(3, 0b111, PROVIDER_KEY), R_BAD_AGGREGATE, 'provider');
    assert_code(mirror, round(3, 0b10111, PROVIDER_KEY), R_BAD_QUORUM, 'an empty slot comes first');
}

/// Whatever the calldata, `verify` returns: `(true, 0)` or `(false, code)`.
#[test]
#[fuzzer(runs: 64)]
fn verify_never_panics(
    value: u256,
    version: u8,
    required: u8,
    timestamp: u64,
    s: u256,
    commitment: felt252,
    node_bitmap: u64,
    provider_key_id: u8,
) {
    let mirror = mirror_for_fuzzing();
    let mut p = payload(required % 12);
    p.value = value;
    p.registry_version = (version % 3).into();
    // Half of them inside the version's window.
    if timestamp % 2 == 0 {
        p.timestamp = timestamp;
    }
    let signature = verifier::interface::SchnorrSignature {
        signature: s,
        commitment: if value.low % 2 == 0 {
            commitment
        } else {
            0x1234
        },
        node_bitmap: if value.low % 4 < 2 {
            node_bitmap
        } else {
            node_bitmap % 0x100
        },
        provider_key_id: (provider_key_id % 4).into(),
    };
    let att = Attestation { payload: p, signature };
    let (ok, code) = mirror.verifier.verify(att, value.high.low_u64());
    assert(!ok && code != 0 && code <= 10 && code != 1 && code != 6, 'a code');
}

#[generate_trait]
impl LowU64 of LowU64Trait {
    fn low_u64(self: u128) -> u64 {
        (self % 0x10000000000000000).try_into().unwrap()
    }
}

/// Keys written out, so a run does not multiply them again.
fn mirror_for_fuzzing() -> Mirror {
    start_cheat_block_timestamp_global(BASE_TIME);
    let g = public_key(1);
    let mut initial = registry(0);
    while initial.node_keys.len() < 8 {
        initial.node_keys.append(g);
    }
    deploy_as(config(), @initial, @array![super::support::add_entry(1, BASE_TIME, 0, g)])
}
