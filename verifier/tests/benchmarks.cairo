//! Gas of the two calls that matter, `verify` and the syncs. Run from `verifier/`:
//!
//!   snforge test benchmarks --gas-report
//!
//! Every test makes one measured call, so its row in the report is that call. The numbers are in
//! the repo README and only there.

use verifier::interface::{IRegistryMirrorDispatcherTrait, PublicKey};
use super::support::{
    BASE_TIME, MOLPHA_KEY, PROVIDER_KEY, add_entry, advance, assert_code, attest, deploy,
    provider_payload, public_key, revoke_entry, round,
};

fn verify(signers: u64, key_id: u32) {
    let mirror = deploy(18);
    let mut bits: u64 = 0;
    let mut i: u64 = 0;
    while i < signers {
        bits = bits * 2 + 1;
        i += 1;
    }
    assert_code(mirror, round(3, bits, key_id), 0, 'accepted');
}

#[test]
fn bench_verify_3_signers() {
    verify(3, 0);
}

#[test]
fn bench_verify_5_signers() {
    verify(5, 0);
}

#[test]
fn bench_verify_5_signers_and_a_provider() {
    verify(5, PROVIDER_KEY);
}

#[test]
fn bench_verify_9_signers() {
    verify(9, 0);
}

#[test]
fn bench_verify_18_signers() {
    verify(18, 0);
}

/// Three rounds later: the read walks back through each change of a signer's slot.
#[test]
fn bench_verify_an_old_version() {
    let mirror = deploy(8);
    for n in array![31_u256, 32, 33].span() {
        advance(mirror, BASE_TIME, 3, array![(0, public_key(*n))].span(), 0xfe);
    }
    assert_code(mirror, round(3, 0b11111, 0), 0, 'accepted');
}

fn sync_nodes(nodes: u32, bits: u64, min_signatures: u8, writes: Span<(u32, PublicKey)>) {
    advance(deploy(nodes), BASE_TIME, min_signatures, writes, bits);
}

#[test]
fn bench_sync_a_new_node_among_8() {
    sync_nodes(8, 0b11111, 3, array![(8, public_key(9))].span());
}

#[test]
fn bench_sync_a_new_node_among_63() {
    sync_nodes(63, 0x3ffff, 3, array![(63, public_key(9))].span());
}

#[test]
fn bench_sync_a_new_minimum() {
    sync_nodes(8, 0b11111, 4, array![].span());
}

fn sync_providers(entry: ByteArray) {
    let mirror = deploy(8);
    let batch = array![entry];
    let att = attest(provider_payload(mirror, BASE_TIME, @batch), 0b11111, MOLPHA_KEY);
    mirror.sync.sync_providers(att, batch);
}

#[test]
fn bench_sync_a_new_provider_key() {
    sync_providers(add_entry(3, BASE_TIME, 9, public_key(77)));
}

#[test]
fn bench_sync_a_revocation() {
    sync_providers(revoke_entry(PROVIDER_KEY, BASE_TIME));
}
