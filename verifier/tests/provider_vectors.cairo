//! `verify` and `verify_provenance` against the Rust verifier's `provider_keys.vectors`. The
//! signatures are used verbatim.
//!
//! Each registry of the vectors becomes a mirror at that version, with the provider keys put in by
//! log entries. The key with the large id is written to storage: a log cannot skip to it.
//!
//! Rust checks a signature against records it is handed; this contract also owns the registry. So
//! two outcomes differ by design, both stricter here: a threshold below the version's minimum is
//! `R_BAD_QUORUM`, and what the calldata alone shows to be wrong is `R_MALFORMED`.

use snforge_std::{map_entry_address, store};
use starknet::storage_access::StorePacking;
use verifier::constants::CURVE_ORDER_Q;
use verifier::interface::{Attestation, IVerifierDispatcherTrait, InitialRegistry};
use verifier::verifier::Verifier::{ProviderRecord, ProviderRecordPacking};
use verifier::verify_codes;
use super::data::{ProviderCase, ProviderKey, ProviderRegistry, load};
use super::support::{Mirror, add_entry, config, deploy_as, revoke_entry};

const PUBLISHED_AT: u64 = 1_705_248_421;

fn keys() -> Array<ProviderKey> {
    load("tests/data/provider_keys.txt")
}

fn mirror(index: u32) -> Mirror {
    let keys = keys();
    assert(keys.len() == 7, 'seven keys');
    let mut entries: Array<ByteArray> = array![];
    for k in keys.span().slice(0, 6) {
        entries.append(add_entry(*k.key_id, *k.active_from, *k.member_id, *k.key));
    }
    for k in keys.span().slice(0, 6) {
        if *k.revoked_at != 0 {
            entries.append(revoke_entry(*k.key_id, *k.revoked_at));
        }
    }
    let registries: Array<ProviderRegistry> = load("tests/data/provider_registries.txt");
    let r = registries.at(index);
    let registry = InitialRegistry {
        version: *r.version,
        previous_root: 4,
        published_at: PUBLISHED_AT,
        min_signatures: 3,
        node_keys: r.node_keys.clone(),
    };
    let mirror = deploy_as(config(), @registry, @entries);
    assert(mirror.verifier.get_total_nodes() == *r.slot_count, 'slots');

    let large = keys.at(6);
    let record: felt252 = StorePacking::pack(
        ProviderRecord {
            member_id: *large.member_id,
            active_from: *large.active_from,
            revoked_at: *large.revoked_at,
        },
    );
    let id: felt252 = (*large.key_id).into();
    store(
        mirror.address,
        map_entry_address(selector!("provider_records"), array![id].span()),
        array![record].span(),
    );
    let mut key: Array<felt252> = array![];
    large.key.serialize(ref key);
    store(
        mirror.address,
        map_entry_address(selector!("provider_keys"), array![id].span()),
        key.span(),
    );
    mirror
}

#[test]
fn every_key_is_stored_as_in_the_vectors() {
    let mirror = mirror(0);
    for k in keys().span() {
        assert(
            mirror
                .verifier
                .get_provider_key(
                    *k.key_id,
                ) == (*k.member_id, *k.active_from, *k.revoked_at, *k.key),
            'key',
        );
    }
}

fn expected(outcome: felt252, att: Attestation) -> u8 {
    let sig = att.signature;
    if sig.signature == 0
        || sig.signature >= CURVE_ORDER_Q()
        || sig.commitment == 0
        || sig.node_bitmap == 0 {
        assert(outcome != 'ok', 'Rust refuses it too');
        return verify_codes::R_MALFORMED;
    }
    if outcome == 'InsufficientSigners' {
        verify_codes::R_MALFORMED
    } else if att.payload.signatures_required < 3 {
        verify_codes::R_BAD_QUORUM
    } else if outcome == 'ok' {
        verify_codes::R_OK
    } else if outcome == 'ProviderAbsent' {
        verify_codes::R_PROVIDER_ABSENT
    } else if outcome == 'InvalidAggregateSignature' {
        verify_codes::R_BAD_SIGNATURE
    } else {
        assert(
            outcome == 'InvalidSignersBitmap'
                || outcome == 'UnknownProviderKey'
                || outcome == 'ProviderKeyNotActive'
                || outcome == 'ProviderKeyRevoked',
            outcome,
        );
        verify_codes::R_BAD_QUORUM
    }
}

fn run(index: u32) -> (u32, u32) {
    let mirror = mirror(index);
    let cases: Array<ProviderCase> = load("tests/data/provider_cases.txt");
    assert(cases.len() == 43, '43 cases');
    let mut run: u32 = 0;
    let mut accepted: u32 = 0;
    for c in cases.span() {
        if *c.registry != index {
            continue;
        }
        run += 1;
        let att = *c.attestation;
        let code = expected(*c.verify, att);
        assert(mirror.verifier.verify(att, 0) == (code == 0, code), *c.name);
        if code == 0 {
            accepted += 1;
        }
        let code = expected(*c.provenance, att);
        assert(
            mirror.verifier.verify_provenance(att, 0, *c.provider_id) == (code == 0, code), *c.name,
        );
    }
    (run, accepted)
}

#[test]
fn every_case_of_the_base_registry() {
    let (_, accepted) = run(0);
    assert(accepted > 8, 'accepted cases');
}

#[test]
fn every_case_of_the_registry_with_holes() {
    let (run, accepted) = run(1);
    assert(run > 1 && accepted > 0, 'accepted cases');
}
