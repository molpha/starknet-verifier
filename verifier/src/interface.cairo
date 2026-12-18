//! Public interface and payload structs — the StarkNet analogue of
//! `IVerifier.sol`. Field names, order and widths match the EVM contract and
//! the Rust verifier's `payload.rs`.

use starknet::ContractAddress;

/// Generic Schnorr proof used for proof-of-possession.
/// * `signature`  — Schnorr scalar `s`.
/// * `commitment` — Ethereum address (low 160 bits) of the commitment point `R`.
#[derive(Drop, Serde, Copy)]
pub struct SchnorrProof {
    pub signature: u256,
    pub commitment: felt252,
}

/// Aggregated Schnorr signature over an `AttestationPayload`.
///
/// `signers_bitmap` uses 0-based bit positions: bit `i` is set iff the key in slot
/// `i` of that registry version signed. Bits `0..63` are node slots and bit
/// `64 + p` is provider slot `p`. Every set bit counts toward
/// `signatures_required`, a provider bit as one signer like a node bit, but at most
/// one provider bit may be set (`R_BAD_QUORUM`); a provider bit also adds its key to
/// the aggregate.
/// Only `signers_bitmap` is covered by the signed message; `signature` and
/// `commitment` are the signature itself.
#[derive(Drop, Serde, Copy)]
pub struct SchnorrSignature {
    pub signature: u256,
    pub commitment: felt252,
    pub signers_bitmap: u256,
}

/// Self-contained signed result payload for one pull round.
///
/// Field order is load bearing — it is the order of the keccak preimage in
/// `_construct_message`, mirrored by `IVerifier.AttestationPayload` (Solidity)
/// and `AttestationPayload` (Rust). Never reorder, insert, or widen a field
/// without a coordinated cross-VM release.
#[derive(Drop, Serde, Copy)]
pub struct AttestationPayload {
    pub value: u256,
    pub source_id: u256,
    pub registry_version: u32,
    pub signatures_required: u8,
    pub timestamp: u64,
}

/// A payload and the aggregate signature over it.
#[derive(Drop, Serde, Copy)]
pub struct Attestation {
    pub payload: AttestationPayload,
    pub signature: SchnorrSignature,
}

#[starknet::interface]
pub trait IVerifier<TContractState> {
    /// Verifies an aggregated Schnorr signature over `attestation.payload`.
    ///
    /// Returns `(success, code)` where `code` is one of `verify_codes`. This is
    /// a total function: it **never panics**, for any calldata. A `false` result
    /// always carries the reason, and the codes match the EVM and Solana
    /// verifiers for identical inputs.
    ///
    /// `max_age` is the caller's freshness window in seconds. `0` disables the
    /// check entirely — which is not a neutral default, since a stateless
    /// verifier accepts a correctly signed payload forever.
    fn verify(self: @TContractState, attestation: Attestation, max_age: u64) -> (bool, u8);

    /// `verify`, then requires that provider `provider_id` signed: the one provider bit of the
    /// signers bitmap must name a key registered under that id, read at the attestation's own
    /// registry version, so a slot reused by a later provider never answers for an older
    /// attestation. Returns `verify`'s own code when it rejects, else `R_PROVIDER_ABSENT` when
    /// the provider did not sign. Total, like `verify`.
    ///
    /// `verify` counts any registered provider's bit on any source: it cannot see which
    /// provider a source names. A consumer that needs one provider pins it here, by its
    /// stable id (`source.provenance.provider`), never by slot.
    fn verify_provenance(
        self: @TContractState, attestation: Attestation, max_age: u64, provider_id: u32,
    ) -> (bool, u8);

    /// Registers a node from its 33-byte compressed pubkey, gated by a Schnorr
    /// proof-of-possession over the registration domain. Admin only. The node
    /// takes the lowest hole in slots 0..63, else the slot after the last node;
    /// with 64 live nodes it panics `'Max nodes reached'`. Provider keys live apart,
    /// so they neither block a node slot nor add to the table a node change copies.
    fn add_node(ref self: TContractState, compressed_pubkey: ByteArray, pop: SchnorrProof);

    /// Registers a provider signer in provider slot `provider_slot` (`1..191`; bit
    /// `64 + provider_slot`) under the stable provider id `id`. Admin only. The slot must be
    /// empty. The key may not be, or ever have been, a node or a provider, and `id` may not
    /// have been used before. The proof of possession is the node construction over
    /// `PROVIDER_POP_DOMAIN`. Publishes a new registry version that keeps the node table; the
    /// key signs for it and every later version until it is removed.
    fn add_provider(
        ref self: TContractState,
        provider_slot: u32,
        compressed_pubkey: ByteArray,
        pop: SchnorrProof,
        id: u32,
    );

    /// Removes the provider in `provider_slot`. Admin only. Publishes a new registry version that
    /// keeps the node table; from it on the slot is empty and may take a new key and id. Older
    /// versions still resolve the slot to the removed key, and `provider_id_of_key` keeps
    /// answering for it.
    fn remove_provider(ref self: TContractState, provider_slot: u32);

    /// Removes a node by its Ethereum-style identity address. `index` is the
    /// node's **0-based** slot in the current registry version and is checked
    /// as a witness, matching the EVM `removeNode(address, uint256)` ABI. The
    /// slot becomes a hole: no other node moves, and trailing holes are
    /// trimmed. Admin only.
    fn remove_node(ref self: TContractState, node: felt252, index: u32);

    /// Transfers the protocol-admin role. Admin only.
    fn transfer_protocol_admin(ref self: TContractState, new_protocol_admin: ContractAddress);

    /// Current registry version (number of node-set snapshots minus one).
    fn get_registry_version(self: @TContractState) -> u32;

    /// Whether `node` is currently registered (status `ACTIVE`).
    fn is_node(self: @TContractState, node: felt252) -> bool;

    /// Lifecycle status of `node`: 0 `NEVER`, 1 `ACTIVE`, 2 `RETIRED`.
    /// A retired address is never reusable.
    fn get_node_status(self: @TContractState, node: felt252) -> u8;

    /// Number of node key slots in the current registry version, holes included. Provider
    /// slots are not part of the node table and never count.
    fn get_total_nodes(self: @TContractState) -> u32;

    /// Lifecycle status of the provider key `key`: 0 `NEVER`, 1 `ACTIVE`, 2 `RETIRED`.
    fn get_provider_status(self: @TContractState, key: felt252) -> u8;

    /// The provider id `key` was registered under, kept after removal: `(false, 0)` when
    /// it was never a provider.
    fn provider_id_of_key(self: @TContractState, key: felt252) -> (bool, u32);

    /// The provider id of the key that held provider slot `provider_slot` in `registry_version`:
    /// `(false, 0)` when the slot held none then (slot 0 included). Panics for an unknown version
    /// or a slot past 191.
    fn provider_id_at(
        self: @TContractState, registry_version: u32, provider_slot: u32,
    ) -> (bool, u32);

    /// Plain-sum aggregate public key over every live node key of the current version.
    /// Provider keys are not part of it: a round signs with nodes, plus at most one provider.
    fn get_aggregate_key(self: @TContractState) -> (u256, u256);

    /// 0-based slot of `node` in the current version; `is_node` distinguishes
    /// "slot 0" from "not registered".
    fn get_node_index(self: @TContractState, node: felt252) -> u32;

    /// Activation timestamp of `registry_version`, and whether it exists.
    fn get_activates_at(self: @TContractState, registry_version: u32) -> (u64, bool);

    /// The protocol admin address.
    fn get_protocol_admin(self: @TContractState) -> ContractAddress;
}
