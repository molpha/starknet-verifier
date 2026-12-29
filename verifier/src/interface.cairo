//! Public interfaces and payload structs, the StarkNet analogue of `IVerifier.sol` and
//! `IRegistryMirror.sol`. Field names, order and widths match the EVM contract and the Rust
//! verifier's `payload.rs`.

/// Aggregated Schnorr signature over an `AttestationPayload`.
///
/// Bit `i` of `node_bitmap` is set iff the node in slot `i` of the payload's registry version
/// signed.
/// `provider_key_id` names the provider key that signed too, 0 for none. A provider counts toward
/// `signatures_required` as one signer, like a node. Both are part of the signed message;
/// `signature` (the scalar `s`) and `commitment` (the Ethereum address of `R`) are the signature.
#[derive(Drop, Serde, Copy)]
pub struct SchnorrSignature {
    pub signature: u256,
    pub commitment: felt252,
    pub node_bitmap: u64,
    pub provider_key_id: u32,
}

/// Self-contained signed result payload for one pull round.
///
/// Field order is load bearing: it is the order of the keccak preimage in `construct_message`,
/// mirrored by `IVerifier.AttestationPayload` (Solidity) and `AttestationPayload` (Rust). Never
/// reorder, insert, or widen a field without a coordinated cross-VM release.
#[derive(Drop, Serde, Copy)]
pub struct AttestationPayload {
    pub value: u256,
    pub source_id: u256,
    pub registry_version: u32,
    pub signatures_required: u8,
    /// Unix milliseconds.
    pub timestamp: u64,
}

/// A payload and the aggregate signature over it.
#[derive(Drop, Serde, Copy)]
pub struct Attestation {
    pub payload: AttestationPayload,
    pub signature: SchnorrSignature,
}

/// A secp256k1 public key. Both coordinates 0 is an empty node slot.
#[derive(Drop, Serde, Copy, PartialEq, starknet::Store)]
pub struct PublicKey {
    pub x: u256,
    pub y: u256,
}

/// What a mirror follows. Fixed at deployment.
#[derive(Drop, Serde, Copy, PartialEq, Debug, starknet::Store)]
pub struct MirrorConfig {
    /// The Molpha program on Solana, as the 32 bytes of its address.
    pub program_id: u256,
    /// The source whose rounds report the newest registry root.
    pub registry_source_id: u256,
    /// The source whose rounds report the provider log root.
    pub provider_log_source_id: u256,
    /// The oldest attestation a sync takes, in seconds.
    pub max_age: u64,
}

/// The registry version a mirror starts at, as Solana holds it.
#[derive(Drop, Serde)]
pub struct InitialRegistry {
    pub version: u32,
    /// The root of the version before, or 0 for the first version with a node.
    pub previous_root: u256,
    pub published_at: u64,
    pub min_signatures: u8,
    /// Slot 0 up. Empty slots are zeros; slots after the last one given are empty.
    pub node_keys: Array<PublicKey>,
}

#[starknet::interface]
pub trait IVerifier<TContractState> {
    /// Verifies an aggregated Schnorr signature over `attestation.payload`.
    ///
    /// Returns `(success, code)` where `code` is one of `verify_codes`. This is a total function:
    /// it **never panics**, for any calldata. A `false` result always carries the reason, and the
    /// codes match the EVM and Solana verifiers for identical inputs.
    ///
    /// `max_age` is the caller's freshness window in seconds. `0` disables the check entirely,
    /// which is not a neutral default, since a stateless verifier accepts a correctly signed
    /// payload forever.
    fn verify(self: @TContractState, attestation: Attestation, max_age: u64) -> (bool, u8);

    /// `verify`, then requires that provider `provider_id` signed: the attestation's provider key
    /// must be one of that provider's. Returns `verify`'s own code when it rejects, else
    /// `R_PROVIDER_ABSENT` when another provider or none signed. Total, like `verify`.
    ///
    /// `verify` counts any provider's key on any source: it cannot see which provider a source
    /// names. A consumer that needs one provider pins it here, by its stable id
    /// (`source.provenance.provider`), never by key id. Id 0 is the Molpha signer.
    fn verify_provenance(
        self: @TContractState, attestation: Attestation, max_age: u64, provider_id: u32,
    ) -> (bool, u8);

    /// The newest registry version this mirror holds.
    fn get_registry_version(self: @TContractState) -> u32;

    /// Number of node slots in the newest version up to the last live one, holes included.
    fn get_total_nodes(self: @TContractState) -> u32;

    /// The root of `registry_version`: equal to Solana's when the mirror holds Solana's data. Like
    /// every view that takes a version, panics when this mirror does not hold it.
    fn get_registry_root(self: @TContractState, registry_version: u32) -> u256;

    /// The key in node slot `slot` of `registry_version`; zeros when the slot is empty.
    fn get_node_key(self: @TContractState, registry_version: u32, slot: u32) -> PublicKey;

    /// The fewest `signatures_required` an attestation of `registry_version` may carry.
    fn get_min_signatures(self: @TContractState, registry_version: u32) -> u8;

    /// When Solana published `registry_version`, in unix seconds, and whether this mirror holds it.
    fn get_activates_at(self: @TContractState, registry_version: u32) -> (u64, bool);

    /// Whether the newest version has a node with this Ethereum-style address.
    fn is_node(self: @TContractState, node: felt252) -> bool;

    /// The provider that provider key `key_id` belongs to: `(false, 0)` for an unknown key. A
    /// revoked key keeps its answer.
    fn provider_of(self: @TContractState, key_id: u32) -> (bool, u32);

    /// Member id, `active_from`, `revoked_at` (0 while it is not revoked) and the key itself.
    /// Panics for an unknown key.
    fn get_provider_key(self: @TContractState, key_id: u32) -> (u32, u64, u64, PublicKey);
}

/// The registry half of the contract. Nobody owns it: a sync carries an attestation of Solana's
/// newest root and anybody may send it. The formats are `docs/registry-sync.md` of molpha-verifier,
/// byte for byte the ones the EVM contract takes. A refused sync panics with the rule's name, or
/// with `['AttestationRejected', code]` where `verify` would have returned `code`.
#[starknet::interface]
pub trait IRegistryMirror<TContractState> {
    /// Moves the node registry forward. `preimages` holds one preimage per version, from the one
    /// after this mirror's to the attested one.
    fn sync_nodes(ref self: TContractState, attestation: Attestation, preimages: Array<ByteArray>);

    /// Appends to the provider log. `entries` holds every entry after this mirror's last one, up to
    /// the attested log root.
    fn sync_providers(
        ref self: TContractState, attestation: Attestation, entries: Array<ByteArray>,
    );

    fn get_mirror_config(self: @TContractState) -> MirrorConfig;

    /// How many provider log entries this mirror holds, and the log root after them.
    fn get_provider_log(self: @TContractState) -> (u32, u256);
}
