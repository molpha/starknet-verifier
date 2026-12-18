//! Molpha Verifier — StarkNet port of `Verifier.sol`.
//!
//! Stores the mirrored node public-key set indexed by `registry_version` and
//! verifies Molpha PoP-Schnorr aggregate signatures. Holds no feed, round, or
//! subscription state — every input is either in the snapshot (node
//! coordinates by version) or in calldata protected by the aggregate signature.
//!
//! Storage model. Each registry version is an immutable snapshot: every
//! `add_node` / `remove_node` publishes a new version and copies the prior key
//! set forward, so historical rounds stay permanently verifiable.
//! Per-`(version, index)` coordinate maps hold the keys, with index 0 reserved
//! for the running plain-sum aggregate and indices `1..=node_count` the key
//! slots — so the `signers_bitmap` bit `i` maps to storage index `i + 1`, which
//! is the same slot as blob element `i` on EVM.
//!
//! Slots are stable. Removing a node zeroes its slot (a hole) instead of moving
//! the last node into it, so every other node keeps the bit it signs with;
//! `add_node` takes the lowest hole, else the slot after the last. `node_count`
//! is the number of slots, holes included, and trailing holes are trimmed.
//! `verify` accepts any quorum of live slots: committee selection is not part of
//! verification, and a set bit past the last slot or on a hole is `R_BAD_QUORUM`.
//!
//! Provider signers. Bits `0..63` are node slots and bit `64 + p` is provider slot `p`
//! (storage index `65 + p`), provider slot 0 being reserved for the Molpha signer. The
//! aggregate key is the plain sum of every set bit, providers included, and
//! `signatures_required` is checked against every set bit: a provider bit counts as one
//! signer like a node bit, so a provider round carries `signatures_required - 1` nodes and
//! the provider. An attestation carries at most one provider bit (`R_BAD_QUORUM`
//! otherwise): a source names one provider. `add_node` is capped at slot 63;
//! `add_provider` / `remove_provider` write the provider segment, and `verify_provenance`
//! ties the provider bit to a stable provider id.

#[starknet::contract]
pub mod Verifier {
    use starknet::secp256k1::Secp256k1Point;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::storage_access::StorePacking;
    use starknet::{ContractAddress, get_block_timestamp, get_caller_address, get_contract_address};
    use crate::byte_utils::{
        append_u256_be, append_u32_be, append_u64_be, append_u8_be, is_address_sized, keccak_bytes,
    };
    use crate::constants::{
        CURVE_ORDER_Q, MESSAGE_PREFIX, MILLIS_PER_SECOND, NODE_ACTIVE, NODE_NEVER, NODE_RETIRED,
        NODE_SLOTS, POP_DOMAIN, PREVIOUS_GRACE, PROVIDER_POP_DOMAIN, PROVIDER_SLOTS, TWO_POW_64,
    };
    use crate::interface::{Attestation, AttestationPayload, IVerifier, SchnorrProof};
    use crate::{bitmap, schnorr, secp256k1_utils as ec, verify_codes};

    /// `2^32` — stride used to pack `(version, index)` into a single storage key.
    const SLOT_STRIDE: felt252 = 0x100000000;

    /// One immutable registry snapshot's header. The key set itself lives in
    /// `key_x` / `key_y` under the same version. `node_count` is the number of
    /// key slots, holes included.
    ///
    /// `exists` is an explicit sentinel because an unwritten `Map` entry reads as
    /// all-zero, and version 0 is a legitimate version; the EVM packs everything
    /// into one word and can use `entry != 0` instead.
    #[derive(Drop, Copy, Serde, starknet::Store)]
    pub struct RegistryEntry {
        pub exists: bool,
        pub is_latest: bool,
        pub node_count: u32,
        pub activates_at: u64,
    }

    /// A provider key's status (`NODE_NEVER` | `NODE_ACTIVE` | `NODE_RETIRED`) and its id, in
    /// one storage entry. The id stays after removal: older versions still hold the key.
    #[derive(Drop, Copy)]
    struct ProviderRecord {
        status: u8,
        id: u32,
    }

    impl ProviderRecordPacking of StorePacking<ProviderRecord, u64> {
        fn pack(value: ProviderRecord) -> u64 {
            value.id.into() * 0x100 + value.status.into()
        }

        fn unpack(value: u64) -> ProviderRecord {
            ProviderRecord {
                status: (value % 0x100).try_into().unwrap(),
                id: (value / 0x100).try_into().unwrap(),
            }
        }
    }

    #[storage]
    struct Storage {
        protocol_admin: ContractAddress,
        // Current registry version. Valid versions are `0..=registry_version`.
        registry_version: u32,
        // version -> immutable snapshot policy.
        registry_entries: Map<u32, RegistryEntry>,
        // packed(version, index) -> affine x / y. Index 0 is the running aggregate. A stored
        // key never has x = 0 (secp256k1 has no point with x = 0: 7 is not a square mod p, and
        // every key passes `decompress`), so `key_x == 0` alone marks a hole.
        key_x: Map<felt252, u256>,
        key_y: Map<felt252, u256>,
        // node identity address -> 1-based slot in the current version
        // (0 = not in the current version).
        node_indexes: Map<felt252, u32>,
        // node identity address -> NODE_NEVER | NODE_ACTIVE | NODE_RETIRED.
        node_status: Map<felt252, u8>,
        // provider key address -> status and id (status NODE_NEVER = never a provider).
        provider_records: Map<felt252, ProviderRecord>,
        // provider ids ever registered; ids are never reused.
        provider_id_used: Map<u32, bool>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        LogNodeAdded: LogNodeAdded,
        LogNodeRemoved: LogNodeRemoved,
        LogProviderAdded: LogProviderAdded,
        LogProviderRemoved: LogProviderRemoved,
        LogProtocolAdminTransferred: LogProtocolAdminTransferred,
        RegistryAdvanced: RegistryAdvanced,
    }

    #[derive(Drop, starknet::Event)]
    pub struct LogNodeAdded {
        #[key]
        pub node: felt252,
        /// 0-based slot within the new version: the lowest hole, else the next slot.
        pub index: u32,
        pub registry_version: u32,
    }

    #[derive(Drop, starknet::Event)]
    pub struct LogNodeRemoved {
        #[key]
        pub node: felt252,
        /// 0-based slot the node occupied in the superseded version; now a hole,
        /// or trimmed if it was the last.
        pub old_index: u32,
        pub registry_version: u32,
    }

    #[derive(Drop, starknet::Event)]
    pub struct LogProviderAdded {
        #[key]
        pub key: felt252,
        #[key]
        pub id: u32,
        /// Provider slot; the key signs at bit `64 + slot`.
        pub slot: u32,
        pub registry_version: u32,
    }

    #[derive(Drop, starknet::Event)]
    pub struct LogProviderRemoved {
        #[key]
        pub key: felt252,
        #[key]
        pub id: u32,
        /// Provider slot, now a hole (or trimmed if it was the last).
        pub slot: u32,
        pub registry_version: u32,
    }

    #[derive(Drop, starknet::Event)]
    pub struct LogProtocolAdminTransferred {
        #[key]
        pub previous_admin: ContractAddress,
        #[key]
        pub new_admin: ContractAddress,
    }

    /// Emitted by every registry mutation, so a watcher can follow version
    /// progression without decoding the individual operations.
    #[derive(Drop, starknet::Event)]
    pub struct RegistryAdvanced {
        #[key]
        pub registry_version: u32,
        pub node_count: u32,
        pub activates_at: u64,
    }

    #[constructor]
    fn constructor(ref self: ContractState, initial_protocol_admin: ContractAddress) {
        assert(initial_protocol_admin.into() != 0_felt252, 'Zero admin');
        self.protocol_admin.write(initial_protocol_admin);
        self.registry_version.write(0);
        // Genesis is the empty set, active from time zero.
        self
            .registry_entries
            .write(
                0, RegistryEntry { exists: true, is_latest: true, node_count: 0, activates_at: 0 },
            );
    }

    /// Packs `(version, index)` into one felt storage key.
    fn slot(version: u32, index: u32) -> felt252 {
        let v: felt252 = version.into();
        v * SLOT_STRIDE + index.into()
    }

    #[abi(embed_v0)]
    impl VerifierImpl of IVerifier<ContractState> {
        /// Total function: every path returns a code, none panics. See
        /// `verify_codes` for the cross-VM numbering, and the stage order below
        /// mirrors `Verifier.sol` exactly — each stage is observable through its
        /// code, so reordering them is a behaviour change.
        fn verify(self: @ContractState, attestation: Attestation, max_age: u64) -> (bool, u8) {
            let payload = attestation.payload;
            let sig = attestation.signature;

            // 1. Calldata-only guards, cheapest first.
            if payload.signatures_required == 0 {
                return (false, verify_codes::R_MALFORMED);
            }
            if sig.signers_bitmap == 0 {
                return (false, verify_codes::R_MALFORMED);
            }
            if sig.signature == 0 || sig.signature >= CURVE_ORDER_Q() {
                return (false, verify_codes::R_MALFORMED);
            }
            // `is_address_sized` is not redundant: a felt252 is wider than an
            // Ethereum address, and hashing an oversized one would panic.
            if sig.commitment == 0 || !is_address_sized(sig.commitment) {
                return (false, verify_codes::R_MALFORMED);
            }
            // A provider bit counts as one signer, like a node bit, but an attestation carries at
            // most one (a source names one provider). Bits 64..255 are the provider bits.
            if bitmap::has_several_bits(provider_bits(sig.signers_bitmap)) {
                return (false, verify_codes::R_BAD_QUORUM);
            }
            if bitmap::pop_count(sig.signers_bitmap) < payload.signatures_required.into() {
                return (false, verify_codes::R_MALFORMED);
            }

            // 2. Freshness. The caller opts in with a non-zero `max_age` and
            // picks a window wide enough to absorb sequencer clock drift.
            // `timestamp` is unix milliseconds; every clock comparison below is
            // in seconds, on its floor.
            let ts_sec = payload.timestamp / MILLIS_PER_SECOND;
            if max_age != 0 {
                let now = get_block_timestamp();
                if ts_sec > now {
                    return (false, verify_codes::R_MALFORMED);
                }
                if now - ts_sec > max_age {
                    return (false, verify_codes::R_STALE);
                }
            }

            // 3. Registry version must exist and be usable at this timestamp.
            let entry = self.registry_entries.read(payload.registry_version);
            if !entry.exists {
                return (false, verify_codes::R_BAD_REGISTRY_VERSION);
            }
            if ts_sec < entry.activates_at {
                return (false, verify_codes::R_NOT_YET_ACTIVE);
            }
            if !entry.is_latest {
                // `exists && !is_latest` implies a successor was published, so
                // `registry_version + 1` cannot overflow.
                let successor = self.registry_entries.read(payload.registry_version + 1);
                if successor.exists {
                    // Widened so the deadline cannot overflow u64.
                    let deadline: u128 = successor.activates_at.into() + PREVIOUS_GRACE.into();
                    if ts_sec.into() > deadline {
                        return (false, verify_codes::R_VERSION_EXPIRED);
                    }
                }
            }

            // 4. Plain-sum coalition key over the signers. Any quorum of live
            // slots verifies; a set bit past the last slot or on a hole names no
            // node and is the bitmap's only bound check.
            let (agg, vacant) = self._aggregate_point(payload.registry_version, sig.signers_bitmap);
            if vacant {
                return (false, verify_codes::R_BAD_QUORUM);
            }
            let agg_point = match agg {
                Option::None => { return (false, verify_codes::R_BAD_AGGREGATE); },
                Option::Some(p) => p,
            };
            let (agg_x, agg_y) = ec::coords(agg_point);
            // The sum reached the point at infinity — a signer set containing a
            // key and its negation. Both are registrable, since they have
            // different Ethereum addresses.
            if agg_x == 0 && agg_y == 0 {
                return (false, verify_codes::R_BAD_AGGREGATE);
            }

            // 5. Aggregate Schnorr verification over the reconstructed message.
            let message = construct_message(payload, sig.signers_bitmap);
            let valid = schnorr::verify_trusted_point(
                agg_point, message, sig.signature, sig.commitment,
            );
            if !valid {
                return (false, verify_codes::R_BAD_SIGNATURE);
            }

            (true, verify_codes::R_OK)
        }

        fn verify_provenance(
            self: @ContractState, attestation: Attestation, max_age: u64, provider_id: u32,
        ) -> (bool, u8) {
            let (ok, code) = self.verify(attestation, max_age);
            if !ok {
                return (false, code);
            }
            // `verify` passed, so there is at most one provider bit, and it names a live key.
            let providers = provider_bits(attestation.signature.signers_bitmap);
            if providers == 0 {
                return (false, verify_codes::R_PROVIDER_ABSENT);
            }
            let provider_slot = if providers.low != 0 {
                bitmap::single_bit_index(providers.low)
            } else {
                128 + bitmap::single_bit_index(providers.high)
            };
            let (known, id) = self
                ._provider_id_in(attestation.payload.registry_version, provider_slot);
            if known && id == provider_id {
                (true, verify_codes::R_OK)
            } else {
                (false, verify_codes::R_PROVIDER_ABSENT)
            }
        }

        fn add_node(ref self: ContractState, compressed_pubkey: ByteArray, pop: SchnorrProof) {
            self._only_protocol_admin();

            let (px, py) = ec::decompress(@compressed_pubkey);
            assert(!(px == 0 && py == 0), 'Invalid public key');
            let node = ec::point_eth_address(px, py);
            assert(node != 0, 'Zero address');

            // Eligibility before the proof: verifying a PoP costs two scalar
            // multiplications, and there is no point paying for one to then
            // reject a duplicate. An address that has ever been registered is
            // never reusable, so a removed node must rotate keys to rejoin. A key is a node or
            // a provider, never both.
            assert(
                self.node_status.read(node) == NODE_NEVER
                    && self.provider_records.read(node).status == NODE_NEVER,
                'Node not eligible',
            );

            let version = self.registry_version.read();
            let entry = self.registry_entries.read(version);
            let count = entry.node_count;

            // Nodes live in slots 0..63. A hole there is reusable, so the node segment only
            // refuses when all 64 are live, whatever the provider slots above it hold.
            let new_slot = self._first_free_slot_below(version, count, NODE_SLOTS);
            assert(new_slot <= NODE_SLOTS, 'Max nodes reached');

            self._verify_pop(px, py, @compressed_pubkey, POP_DOMAIN(), pop);
            let new_count = if new_slot > count {
                count + 1
            } else {
                count
            };

            let (agg_x, agg_y) = self._aggregate_plus(version, px, py);

            let new_version = version + 1;
            self._copy_nodes_forward(version, new_version, count, 0);
            self.key_x.write(slot(new_version, 0), agg_x);
            self.key_y.write(slot(new_version, 0), agg_y);
            self.key_x.write(slot(new_version, new_slot), px);
            self.key_y.write(slot(new_version, new_slot), py);
            self.node_indexes.write(node, new_slot);
            self.node_status.write(node, NODE_ACTIVE);

            self._publish_registry_transition(version, new_count);

            self
                .emit(
                    Event::LogNodeAdded(
                        LogNodeAdded { node, index: new_slot - 1, registry_version: new_version },
                    ),
                );
        }

        /// `index` is the node's 0-based slot in the current version and is
        /// required as a witness: the caller must name the slot it believes the
        /// node occupies. Slots are stable, so the witness guards against a
        /// stale client naming the wrong node rather than against a swap.
        fn remove_node(ref self: ContractState, node: felt252, index: u32) {
            self._only_protocol_admin();

            assert(self.node_status.read(node) == NODE_ACTIVE, 'Node not eligible');

            let version = self.registry_version.read();
            let entry = self.registry_entries.read(version);
            let count = entry.node_count;
            assert(count != 0 && index < count, 'Index witness mismatch');

            let node_slot = index + 1;
            let px = self.key_x.read(slot(version, node_slot));
            let py = self.key_y.read(slot(version, node_slot));
            assert(ec::point_eth_address(px, py) == node, 'Index witness mismatch');

            let new_count = self._publish_hole(version, count, node_slot, px, py);
            self.node_indexes.write(node, 0);
            self.node_status.write(node, NODE_RETIRED);

            self._publish_registry_transition(version, new_count);

            self
                .emit(
                    Event::LogNodeRemoved(
                        LogNodeRemoved { node, old_index: index, registry_version: version + 1 },
                    ),
                );
        }

        fn add_provider(
            ref self: ContractState,
            provider_slot: u32,
            compressed_pubkey: ByteArray,
            pop: SchnorrProof,
            id: u32,
        ) {
            self._only_protocol_admin();
            let key_slot = provider_storage_index(provider_slot);

            let (px, py) = ec::decompress(@compressed_pubkey);
            assert(!(px == 0 && py == 0), 'Invalid public key');
            let key = ec::point_eth_address(px, py);
            assert(key != 0, 'Zero address');
            assert(
                self.node_status.read(key) == NODE_NEVER
                    && self.provider_records.read(key).status == NODE_NEVER,
                'Provider not eligible',
            );
            assert(!self.provider_id_used.read(id), 'Provider id taken');

            let version = self.registry_version.read();
            let count = self.registry_entries.read(version).node_count;
            if key_slot <= count {
                assert(self.key_x.read(slot(version, key_slot)) == 0, 'Provider slot taken');
            }

            self._verify_pop(px, py, @compressed_pubkey, PROVIDER_POP_DOMAIN(), pop);

            // A slot past the table grows it; the gap up to the slot reads as holes, because an
            // unwritten storage entry is zero.
            let new_count = if key_slot > count {
                key_slot
            } else {
                count
            };
            let (agg_x, agg_y) = self._aggregate_plus(version, px, py);

            let new_version = version + 1;
            self._copy_nodes_forward(version, new_version, count, 0);
            self.key_x.write(slot(new_version, 0), agg_x);
            self.key_y.write(slot(new_version, 0), agg_y);
            self.key_x.write(slot(new_version, key_slot), px);
            self.key_y.write(slot(new_version, key_slot), py);
            self.provider_records.write(key, ProviderRecord { status: NODE_ACTIVE, id });
            self.provider_id_used.write(id, true);

            self._publish_registry_transition(version, new_count);

            self
                .emit(
                    Event::LogProviderAdded(
                        LogProviderAdded {
                            key, id, slot: provider_slot, registry_version: new_version,
                        },
                    ),
                );
        }

        fn remove_provider(ref self: ContractState, provider_slot: u32) {
            self._only_protocol_admin();
            let key_slot = provider_storage_index(provider_slot);

            let version = self.registry_version.read();
            let count = self.registry_entries.read(version).node_count;
            assert(key_slot <= count, 'Provider not found');
            let px = self.key_x.read(slot(version, key_slot));
            let py = self.key_y.read(slot(version, key_slot));
            assert(!(px == 0 && py == 0), 'Provider not found');
            let key = ec::point_eth_address(px, py);

            let new_count = self._publish_hole(version, count, key_slot, px, py);
            let id = self.provider_records.read(key).id;
            self.provider_records.write(key, ProviderRecord { status: NODE_RETIRED, id });

            self._publish_registry_transition(version, new_count);

            // The id stays with the key: older versions still hold it in their table.
            self
                .emit(
                    Event::LogProviderRemoved(
                        LogProviderRemoved {
                            key, id, slot: provider_slot, registry_version: version + 1,
                        },
                    ),
                );
        }

        fn transfer_protocol_admin(ref self: ContractState, new_protocol_admin: ContractAddress) {
            self._only_protocol_admin();
            assert(new_protocol_admin.into() != 0_felt252, 'Zero admin');
            let previous_admin = self.protocol_admin.read();
            self.protocol_admin.write(new_protocol_admin);
            self
                .emit(
                    Event::LogProtocolAdminTransferred(
                        LogProtocolAdminTransferred {
                            previous_admin, new_admin: new_protocol_admin,
                        },
                    ),
                );
        }

        fn get_registry_version(self: @ContractState) -> u32 {
            self.registry_version.read()
        }

        fn is_node(self: @ContractState, node: felt252) -> bool {
            self.node_status.read(node) == NODE_ACTIVE
        }

        fn get_node_status(self: @ContractState, node: felt252) -> u8 {
            self.node_status.read(node)
        }

        fn get_total_nodes(self: @ContractState) -> u32 {
            self.registry_entries.read(self.registry_version.read()).node_count
        }

        fn get_provider_status(self: @ContractState, key: felt252) -> u8 {
            self.provider_records.read(key).status
        }

        fn provider_id_of_key(self: @ContractState, key: felt252) -> (bool, u32) {
            self._provider_id_of(key)
        }

        fn provider_id_at(
            self: @ContractState, registry_version: u32, provider_slot: u32,
        ) -> (bool, u32) {
            assert(self.registry_entries.read(registry_version).exists, 'Invalid registry version');
            assert(provider_slot < PROVIDER_SLOTS, 'Invalid provider slot');
            self._provider_id_in(registry_version, provider_slot)
        }

        fn get_aggregate_key(self: @ContractState) -> (u256, u256) {
            let version = self.registry_version.read();
            (self.key_x.read(slot(version, 0)), self.key_y.read(slot(version, 0)))
        }

        /// 0-based slot; check `is_node` to distinguish slot 0 from "not registered".
        fn get_node_index(self: @ContractState, node: felt252) -> u32 {
            let stored = self.node_indexes.read(node);
            if stored == 0 {
                return 0;
            }
            stored - 1
        }

        fn get_activates_at(self: @ContractState, registry_version: u32) -> (u64, bool) {
            let entry = self.registry_entries.read(registry_version);
            (entry.activates_at, entry.exists)
        }

        fn get_protocol_admin(self: @ContractState) -> ContractAddress {
            self.protocol_admin.read()
        }
    }

    /// Bits 64..255 of the signers bitmap, shifted down: bit `p` is provider slot `p`.
    fn provider_bits(signers_bitmap: u256) -> u256 {
        u256 {
            low: signers_bitmap.low / TWO_POW_64 + (signers_bitmap.high % TWO_POW_64) * TWO_POW_64,
            high: signers_bitmap.high / TWO_POW_64,
        }
    }

    /// 1-based storage index of provider slot `slot` (bit `64 + slot`), panicking outside
    /// `1..191`: slot 0 is reserved for the Molpha signer.
    fn provider_storage_index(provider_slot: u32) -> u32 {
        assert(provider_slot != 0 && provider_slot < PROVIDER_SLOTS, 'Invalid provider slot');
        provider_index(provider_slot)
    }

    /// 1-based storage index of provider slot `provider_slot`, unchecked.
    fn provider_index(provider_slot: u32) -> u32 {
        NODE_SLOTS + provider_slot + 1
    }

    /// message = keccak256("MOLPHA_MESSAGE_V1" ‖ value ‖ sourceId ‖
    ///                     u32(registryVersion) ‖ u8(signaturesRequired) ‖
    ///                     u64(timestamp, unix ms) ‖ signersBitmap)
    ///
    /// 141-byte preimage. Field order and the narrow widths are shared with
    /// `VerifierLib.constructMessage`, `compute_message_hash` and the Go node
    /// client's `buildMessage`; changing either breaks every chain at once.
    fn construct_message(payload: AttestationPayload, signers_bitmap: u256) -> u256 {
        let mut buf: ByteArray = "";
        append_u256_be(ref buf, MESSAGE_PREFIX());
        append_u256_be(ref buf, payload.value);
        append_u256_be(ref buf, payload.source_id);
        append_u32_be(ref buf, payload.registry_version);
        append_u8_be(ref buf, payload.signatures_required);
        append_u64_be(ref buf, payload.timestamp);
        append_u256_be(ref buf, signers_bitmap);
        keccak_bytes(@buf)
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn _only_protocol_admin(self: @ContractState) {
            assert(get_caller_address() == self.protocol_admin.read(), 'Not protocol admin');
        }

        /// Common transition tail: stamps activation, retires the predecessor's
        /// `is_latest` flag and advances the version. Every mutation ends here.
        fn _publish_registry_transition(
            ref self: ContractState, previous_version: u32, node_count: u32,
        ) {
            let new_version = previous_version + 1;
            let activates_at = get_block_timestamp();

            let mut previous = self.registry_entries.read(previous_version);
            previous.is_latest = false;
            self.registry_entries.write(previous_version, previous);

            self
                .registry_entries
                .write(
                    new_version,
                    RegistryEntry { exists: true, is_latest: true, node_count, activates_at },
                );
            self.registry_version.write(new_version);

            self
                .emit(
                    Event::RegistryAdvanced(
                        RegistryAdvanced {
                            registry_version: new_version, node_count, activates_at,
                        },
                    ),
                );
        }

        /// Plain EC sum of the signers' public keys, ascending bit order,
        /// returned as a curve point so the caller avoids an extra
        /// coordinates → point round-trip. The 256-bit bitmap is walked as two
        /// native `u128` halves to keep each shift on the cheaper width.
        ///
        /// The second return value is `true` when a set bit named no live node:
        /// its slot is past the last slot or a hole, either of which reads as the
        /// zero pair. That is the bitmap's only bound check.
        ///
        /// `None` means a stored coordinate pair was not on the curve, which
        /// registration makes impossible — it is represented rather than
        /// asserted only so that `verify` stays total.
        fn _aggregate_point(
            self: @ContractState, version: u32, signers_bitmap: u256,
        ) -> (Option<Secp256k1Point>, bool) {
            let mut ok = true;
            let mut vacant = false;
            let mut acc: Option<Secp256k1Point> = Option::None;
            // Node bits 0..63 are dense, so they are walked bit by bit. The provider bits
            // 64..255 hold one set bit at most, so they are visited by set bit instead of
            // walking up to 190 empty positions.
            let low = signers_bitmap.low;
            acc = self._accumulate_word(version, low % TWO_POW_64, 0, acc, ref ok, ref vacant);
            acc = self
                ._accumulate_set_bits(
                    version, low / TWO_POW_64, NODE_SLOTS, acc, ref ok, ref vacant,
                );
            acc = self
                ._accumulate_set_bits(version, signers_bitmap.high, 128, acc, ref ok, ref vacant);
            if !ok {
                return (Option::None, vacant);
            }
            (acc, vacant)
        }

        /// Adds every signer set in `word` into `acc`, walking it bit by bit. `base` is
        /// the bit offset of `word`'s bit 0; bit `base + pos` is stored at index
        /// `base + pos + 1`.
        fn _accumulate_word(
            self: @ContractState,
            version: u32,
            mut word: u128,
            base: u32,
            mut acc: Option<Secp256k1Point>,
            ref ok: bool,
            ref vacant: bool,
        ) -> Option<Secp256k1Point> {
            let mut pos: u32 = 0;
            while word != 0 {
                if word % 2 == 1 {
                    let signer_slot = base + pos + 1;
                    let x = self.key_x.read(slot(version, signer_slot));
                    let y = self.key_y.read(slot(version, signer_slot));
                    // `new_point(0, 0)` is accepted as the point at infinity, so a hole
                    // has to be caught before it is parsed.
                    if x == 0 && y == 0 {
                        vacant = true;
                    }
                    match ec::new_point(x, y) {
                        Option::None => { ok = false; },
                        Option::Some(pt) => {
                            acc = match acc {
                                Option::None => Option::Some(pt),
                                Option::Some(a) => Option::Some(ec::add(a, pt)),
                            };
                        },
                    }
                }
                word = word / 2;
                pos += 1;
            }
            acc
        }

        /// `_accumulate_word` for a sparse word: each step takes the lowest set bit
        /// (`word & (~word + 1)`) and finds its position by halving, so the cost follows the
        /// number of set bits, not the position of the highest.
        fn _accumulate_set_bits(
            self: @ContractState,
            version: u32,
            mut word: u128,
            base: u32,
            mut acc: Option<Secp256k1Point>,
            ref ok: bool,
            ref vacant: bool,
        ) -> Option<Secp256k1Point> {
            while word != 0 {
                let lowest = word & (~word + 1);
                word -= lowest;
                acc = self
                    ._accumulate_word(
                        version,
                        1,
                        base + bitmap::single_bit_index(lowest),
                        acc,
                        ref ok,
                        ref vacant,
                    );
            }
            acc
        }

        /// The 1-based storage index of the lowest hole among the first `limit` slots, else
        /// `min(count, limit) + 1`: the slot after the last when the table is shorter than
        /// `limit`, or `limit + 1` (no room) when the first `limit` slots are all live.
        fn _first_free_slot_below(
            self: @ContractState, version: u32, count: u32, limit: u32,
        ) -> u32 {
            let end = if count < limit {
                count
            } else {
                limit
            };
            let mut i: u32 = 1;
            while i <= end {
                if self.key_x.read(slot(version, i)) == 0 {
                    break;
                }
                i += 1;
            }
            i
        }

        /// The running aggregate of `version` plus `(px, py)`. An aggregate of zero means no
        /// live key yet (an empty registry, or one emptied by removals).
        fn _aggregate_plus(self: @ContractState, version: u32, px: u256, py: u256) -> (u256, u256) {
            let cx = self.key_x.read(slot(version, 0));
            let cy = self.key_y.read(slot(version, 0));
            if cx == 0 && cy == 0 {
                (px, py)
            } else {
                ec::add_coords(cx, cy, px, py)
            }
        }

        /// Writes the next version's key table with storage index `key_slot` (holding
        /// `(px, py)`) turned into a hole and the running aggregate reduced by that key, and
        /// returns the new slot count, trailing holes trimmed. No other key moves. The caller
        /// publishes the transition.
        fn _publish_hole(
            ref self: ContractState, version: u32, count: u32, key_slot: u32, px: u256, py: u256,
        ) -> u32 {
            // New aggregate = old aggregate - removed key (zero point if it was the only live
            // key, i.e. the aggregate is that very key).
            let cx = self.key_x.read(slot(version, 0));
            let cy = self.key_y.read(slot(version, 0));
            let (agg_x, agg_y) = if cx == px && cy == py {
                (0_u256, 0_u256)
            } else {
                let neg_py = crate::constants::FIELD_P() - py;
                ec::add_coords(cx, cy, px, neg_py)
            };

            // The slot becomes a hole by not being copied; no other key moves.
            let new_version = version + 1;
            self._copy_nodes_forward(version, new_version, count, key_slot);

            // Trailing holes are trimmed so the table ends on a live key.
            let mut new_count = count;
            while new_count != 0 && self.key_x.read(slot(new_version, new_count)) == 0 {
                new_count -= 1;
            }

            self.key_x.write(slot(new_version, 0), agg_x);
            self.key_y.write(slot(new_version, 0), agg_y);
            new_count
        }

        /// The provider id of the key in provider slot `provider_slot` of `version`, or
        /// `(false, 0)` for a hole or a slot past the table (both read as the zero pair).
        fn _provider_id_in(self: @ContractState, version: u32, provider_slot: u32) -> (bool, u32) {
            let index = provider_index(provider_slot);
            let x = self.key_x.read(slot(version, index));
            if x == 0 {
                return (false, 0);
            }
            let y = self.key_y.read(slot(version, index));
            self._provider_id_of(ec::point_eth_address(x, y))
        }

        /// `(true, id)` for a key ever registered as a provider, else `(false, 0)`.
        fn _provider_id_of(self: @ContractState, key: felt252) -> (bool, u32) {
            let record = self.provider_records.read(key);
            if record.status == NODE_NEVER {
                return (false, 0);
            }
            (true, record.id)
        }

        /// Copies the live keys of slots `1..=count` from `from_version` to `to_version`,
        /// except storage index `skip` (0 = none), which is left a hole. Historical
        /// snapshots stay immutable.
        ///
        /// Holes are not written: `to_version` is new, and an unwritten entry already reads as
        /// the zero pair. A slot is a hole exactly when its x is zero (see `key_x`). The reads stay
        /// O(count) per mutation (one x read per slot, plus a y read per live key), where the EVM
        /// writes one SSTORE2 blob: with a provider in slot 191 that is 256 slots on an admin-only
        /// path, a known cost of the fixed bit-to-slot layout.
        fn _copy_nodes_forward(
            ref self: ContractState, from_version: u32, to_version: u32, count: u32, skip: u32,
        ) {
            let mut i: u32 = 1;
            while i <= count {
                if i != skip {
                    let x = self.key_x.read(slot(from_version, i));
                    if x != 0 {
                        self.key_x.write(slot(to_version, i), x);
                        self
                            .key_y
                            .write(slot(to_version, i), self.key_y.read(slot(from_version, i)));
                    }
                }
                i += 1;
            }
        }

        /// digest = keccak256(domain ‖ contractAddress ‖ compressedPubKey), verified with
        /// the defensive Schnorr check. `domain` is `POP_DOMAIN` for a node and
        /// `PROVIDER_POP_DOMAIN` for a provider, so neither proof stands in for the other.
        ///
        /// Binds the proof to this deployment so a PoP cannot be replayed onto
        /// another chain's verifier. NOTE: the EVM contract hashes
        /// `address(this)` as 20 bytes; here the StarkNet contract address is
        /// hashed as 32 bytes, because a StarkNet address is a felt and does not
        /// fit 20. PoP is registration-only and never part of `verify`, so this
        /// divergence does not affect cross-chain payload verification.
        fn _verify_pop(
            self: @ContractState,
            px: u256,
            py: u256,
            comp: @ByteArray,
            domain: u256,
            pop: SchnorrProof,
        ) {
            let mut buf: ByteArray = "";
            append_u256_be(ref buf, domain);
            let addr_felt: felt252 = get_contract_address().into();
            append_u256_be(ref buf, addr_felt.into());
            buf.append(comp);
            let digest = keccak_bytes(@buf);
            let valid = schnorr::verify(px, py, digest, pop.signature, pop.commitment);
            assert(valid, 'Invalid PoP');
        }
    }
}
