//! Molpha Verifier, the StarkNet port of `Verifier.sol`: verifies Molpha attestations against a
//! mirror of the Solana registry.
//!
//! Two copies, each a chain of hashes on Solana, advance on their own:
//!
//! - **Nodes.** 64 slots per registry version, node slot `i` signing at bit `i` of `node_bitmap`.
//! An
//!   attestation names its version, and a version accepts rounds dated from its publish time until
//!   `REGISTRY_GRACE_SECONDS` after its successor's.
//! - **Provider keys.** One record per key, never deleted. An attestation names a key by id, and a
//!   key accepts rounds dated inside its own active time, whatever the registry version is.
//!
//! Nobody owns this contract. `sync_nodes` and `sync_providers` take an attestation of Solana's
//! newest root, signed by the Molpha signer and a quorum of the nodes this mirror already has.
//!
//! **The signature of a batch is checked only with keys held before it.** The aggregate key is a
//! plain sum, which is safe because Solana makes every key prove possession. A key read from a
//! batch has proved nothing yet: it could be chosen to cancel the honest keys out of the sum, and
//! its author alone could then sign for all of them. So both syncs check the signature before they
//! read a key out of the batch, and a node that the batch changes may not sign it.
//!
//! Storage model. The EVM keeps one blob per version with the whole node table; here a version
//! stores only the slots it changed. `node_heads[slot]` is the version that last changed a slot,
//! and each change remembers the one before it, so a round at an older version walks back one step
//! per later change of that slot. The newest version, which nearly every round names, never walks.

#[starknet::contract]
pub mod Verifier {
    use starknet::get_block_timestamp;
    use starknet::secp256k1::Secp256k1Point;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::storage_access::StorePacking;
    use crate::byte_utils::{
        append_u256_be, append_u32_be, append_u64_be, append_u8_be, is_address_sized, keccak_bytes,
    };
    use crate::constants::{
        CURVE_ORDER_Q, MESSAGE_PREFIX, MILLIS_PER_SECOND, MIN_SIGNATURES_FLOOR, MOLPHA_SIGNER_ID,
        NODE_SLOTS, REGISTRY_GRACE_SECONDS,
    };
    use crate::interface::{
        Attestation, AttestationPayload, IRegistryMirror, IVerifier, InitialRegistry, MirrorConfig,
        PublicKey,
    };
    use crate::registry_sync::ProviderEntry;
    use crate::{bitmap, registry_sync, schnorr, secp256k1_utils as ec, verify_codes};

    /// `2^32`: packs `(version, slot)` into one storage key.
    const SLOT_STRIDE: felt252 = 0x100000000;

    /// One registry version. `exists` is explicit because an unwritten `Map` entry reads as zero.
    /// Stored in one `u128`, so reading or writing it is one storage access.
    #[derive(Drop, Copy, PartialEq, Debug)]
    pub struct RegistryEntry {
        pub exists: bool,
        pub is_latest: bool,
        /// Node slots up to the last live one, holes included (0..64).
        pub slot_count: u32,
        /// Slots that hold a key (0..64).
        pub live_nodes: u32,
        pub min_signatures: u8,
        /// Solana unix seconds.
        pub published_at: u64,
    }

    // Bit layout: `exists` 0, `is_latest` 1, `slot_count` 2..9, `live_nodes` 10..17,
    // `min_signatures` 18..25, `published_at` 26..89.
    const SLOT_COUNT_SHIFT: u128 = 0x4;
    const LIVE_NODES_SHIFT: u128 = 0x400;
    const MIN_SIGNATURES_SHIFT: u128 = 0x40000;
    const PUBLISHED_AT_SHIFT: u128 = 0x4000000;

    pub impl RegistryEntryPacking of StorePacking<RegistryEntry, u128> {
        fn pack(value: RegistryEntry) -> u128 {
            let exists: u128 = if value.exists {
                1
            } else {
                0
            };
            let is_latest: u128 = if value.is_latest {
                2
            } else {
                0
            };
            exists
                + is_latest
                + value.slot_count.into() * SLOT_COUNT_SHIFT
                + value.live_nodes.into() * LIVE_NODES_SHIFT
                + value.min_signatures.into() * MIN_SIGNATURES_SHIFT
                + value.published_at.into() * PUBLISHED_AT_SHIFT
        }

        fn unpack(value: u128) -> RegistryEntry {
            RegistryEntry {
                exists: value % 2 == 1,
                is_latest: (value / 2) % 2 == 1,
                slot_count: ((value / SLOT_COUNT_SHIFT) % 0x100).try_into().unwrap(),
                live_nodes: ((value / LIVE_NODES_SHIFT) % 0x100).try_into().unwrap(),
                min_signatures: ((value / MIN_SIGNATURES_SHIFT) % 0x100).try_into().unwrap(),
                published_at: (value / PUBLISHED_AT_SHIFT).try_into().unwrap(),
            }
        }
    }

    /// Everything about a provider key but the key. `active_from` is never 0 in a stored record, so
    /// 0 is a key this mirror does not know.
    #[derive(Drop, Copy, PartialEq, Debug)]
    pub struct ProviderRecord {
        pub member_id: u32,
        pub active_from: u64,
        /// 0 while the key is not revoked.
        pub revoked_at: u64,
    }

    const TWO_POW_64: u128 = 0x10000000000000000;

    /// `active_from` (bits 0..63), `revoked_at` (64..127), `member_id` (128..159).
    pub impl ProviderRecordPacking of StorePacking<ProviderRecord, felt252> {
        fn pack(value: ProviderRecord) -> felt252 {
            let packed = u256 {
                low: value.active_from.into() + value.revoked_at.into() * TWO_POW_64,
                high: value.member_id.into(),
            };
            packed.try_into().unwrap()
        }

        fn unpack(value: felt252) -> ProviderRecord {
            let packed: u256 = value.into();
            ProviderRecord {
                member_id: packed.high.try_into().unwrap(),
                active_from: (packed.low % TWO_POW_64).try_into().unwrap(),
                revoked_at: (packed.low / TWO_POW_64).try_into().unwrap(),
            }
        }
    }

    #[storage]
    struct Storage {
        config: MirrorConfig,
        registry_version: u32,
        registry_entries: Map<u32, RegistryEntry>,
        registry_roots: Map<u32, u256>,
        // node slot -> the version that last changed it. A slot nobody ever held reads version 0,
        // where it is empty.
        node_heads: Map<u32, u32>,
        // packed(version, node slot) -> the key that version put there; zeros for a removal.
        node_keys: Map<felt252, PublicKey>,
        // packed(version, node slot) -> the version that changed the slot before.
        node_previous: Map<felt252, u32>,
        provider_log_root: u256,
        provider_log_entries: u32,
        // Provider key ids count from 1.
        provider_key_count: u32,
        provider_records: Map<u32, ProviderRecord>,
        provider_keys: Map<u32, PublicKey>,
        // The ids of the Molpha signer's keys, oldest first.
        molpha_key_count: u32,
        molpha_key_ids: Map<u32, u32>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        RegistryAdvanced: RegistryAdvanced,
        ProviderLogAdvanced: ProviderLogAdvanced,
        ProviderKeyAdded: ProviderKeyAdded,
        ProviderKeyRevoked: ProviderKeyRevoked,
    }

    /// One per version, also for those a batch only passes through.
    #[derive(Drop, starknet::Event)]
    pub struct RegistryAdvanced {
        #[key]
        pub registry_version: u32,
        pub root: u256,
        pub published_at: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ProviderLogAdvanced {
        pub entries: u32,
        pub root: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ProviderKeyAdded {
        #[key]
        pub key_id: u32,
        #[key]
        pub member_id: u32,
        pub active_from: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ProviderKeyRevoked {
        #[key]
        pub key_id: u32,
        #[key]
        pub member_id: u32,
        pub revoked_at: u64,
    }

    /// Deploys a mirror that starts at one version and at one length of the provider log.
    ///
    /// The mirror computes its root and its log root from the data, so it cannot start with records
    /// that disagree with them. **Nothing here proves the data is Solana's**: compare
    /// `get_registry_root` and `get_provider_log` with the `RegistryState` account before using the
    /// contract. `entries` is every provider log entry so far, from the first.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        config: MirrorConfig,
        registry: InitialRegistry,
        entries: Array<ByteArray>,
    ) {
        assert(
            config.registry_source_id != 0
                && config.provider_log_source_id != 0
                && config.registry_source_id != config.provider_log_source_id
                && config.max_age != 0,
            'InvalidConfig',
        );
        self.config.write(config);

        assert(registry.min_signatures >= MIN_SIGNATURES_FLOOR, 'MinSignaturesTooLow');
        let mut table = registry.node_keys;
        assert(table.len() <= NODE_SLOTS, 'InvalidNodeTable');
        while table.len() < NODE_SLOTS {
            table.append(PublicKey { x: 0, y: 0 });
        }
        let previous_root = if registry.previous_root == 0 {
            registry_sync::registry_anchor(config.program_id)
        } else {
            registry.previous_root
        };
        let version = registry.version;
        let mut slot: u32 = 0;
        while slot < NODE_SLOTS {
            let key = *table.at(slot);
            if !registry_sync::is_empty(key) {
                self._write_node(version, slot, key);
            }
            slot += 1;
        }
        let (slot_count, live_nodes) = registry_sync::count_nodes(table.span());
        let root = registry_sync::registry_root(
            previous_root,
            version,
            registry.published_at,
            registry.min_signatures,
            registry_sync::node_keys_hash(table.span()),
        );
        self
            ._store_version(
                version,
                root,
                RegistryEntry {
                    exists: true,
                    is_latest: true,
                    slot_count,
                    live_nodes,
                    min_signatures: registry.min_signatures,
                    published_at: registry.published_at,
                },
            );
        self.registry_version.write(version);

        let log_root = self
            ._apply_entries(registry_sync::provider_log_anchor(config.program_id), entries.span());
        self._store_log(log_root, entries.len());
    }

    #[abi(embed_v0)]
    impl VerifierImpl of IVerifier<ContractState> {
        /// Total function: every path returns a code, none panics. The order below mirrors
        /// `Verifier.sol` exactly. Each stage is observable through its code, so reordering them is
        /// a behaviour change.
        fn verify(self: @ContractState, attestation: Attestation, max_age: u64) -> (bool, u8) {
            // Cheapest first: calldata only, then storage, then hashing and the curve.
            let code = check_format(attestation);
            if code != verify_codes::R_OK {
                return (false, code);
            }

            // The caller opts in with a non-zero `max_age` and picks a window wide enough to absorb
            // sequencer clock drift. `timestamp` is unix milliseconds; every clock comparison is in
            // seconds, on its floor.
            let ts = attestation.payload.timestamp / MILLIS_PER_SECOND;
            if max_age != 0 {
                let now = get_block_timestamp();
                if ts > now {
                    return (false, verify_codes::R_MALFORMED);
                }
                if now - ts > max_age {
                    return (false, verify_codes::R_STALE);
                }
            }

            let code = self._check_round(attestation, ts);
            (code == verify_codes::R_OK, code)
        }

        fn verify_provenance(
            self: @ContractState, attestation: Attestation, max_age: u64, provider_id: u32,
        ) -> (bool, u8) {
            let (ok, code) = self.verify(attestation, max_age);
            if !ok {
                return (false, code);
            }
            let (known, id) = self.provider_of(attestation.signature.provider_key_id);
            if known && id == provider_id {
                (true, verify_codes::R_OK)
            } else {
                (false, verify_codes::R_PROVIDER_ABSENT)
            }
        }

        fn get_registry_version(self: @ContractState) -> u32 {
            self.registry_version.read()
        }

        fn get_total_nodes(self: @ContractState) -> u32 {
            self.registry_entries.read(self.registry_version.read()).slot_count
        }

        fn get_registry_root(self: @ContractState, registry_version: u32) -> u256 {
            self._existing_entry(registry_version);
            self.registry_roots.read(registry_version)
        }

        fn get_node_key(self: @ContractState, registry_version: u32, slot: u32) -> PublicKey {
            self._existing_entry(registry_version);
            self._node_key(registry_version, slot)
        }

        fn get_min_signatures(self: @ContractState, registry_version: u32) -> u8 {
            self._existing_entry(registry_version).min_signatures
        }

        fn get_activates_at(self: @ContractState, registry_version: u32) -> (u64, bool) {
            let entry = self.registry_entries.read(registry_version);
            (entry.published_at, entry.exists)
        }

        fn is_node(self: @ContractState, node: felt252) -> bool {
            let version = self.registry_version.read();
            let end = self.registry_entries.read(version).slot_count;
            let mut slot: u32 = 0;
            loop {
                if slot == end {
                    break false;
                }
                let key = self._node_key(version, slot);
                if !registry_sync::is_empty(key) && ec::point_eth_address(key.x, key.y) == node {
                    break true;
                }
                slot += 1;
            }
        }

        fn provider_of(self: @ContractState, key_id: u32) -> (bool, u32) {
            let record = self.provider_records.read(key_id);
            (record.active_from != 0, record.member_id)
        }

        fn get_provider_key(self: @ContractState, key_id: u32) -> (u32, u64, u64, PublicKey) {
            let record = self.provider_records.read(key_id);
            assert(record.active_from != 0, 'UnknownProviderKey');
            (
                record.member_id,
                record.active_from,
                record.revoked_at,
                self.provider_keys.read(key_id),
            )
        }
    }

    #[abi(embed_v0)]
    impl RegistryMirrorImpl of IRegistryMirror<ContractState> {
        fn sync_nodes(
            ref self: ContractState, attestation: Attestation, preimages: Array<ByteArray>,
        ) {
            let version = self.registry_version.read();
            let entry = self.registry_entries.read(version);

            // Everything about the signature, before anything of the batch is read. It is checked
            // with the node table of this mirror's version, although the attestation is stamped
            // with a later one.
            let ts = self
                ._require_sync_attestation(attestation, self.config.registry_source_id.read());
            require_floor(attestation, entry);
            require_ok(self._check_signature(attestation, version, ts));

            assert(preimages.len() != 0, 'EmptyBatch');
            let before = self._node_table(version);
            let (after, root) = self._apply_preimages(before, preimages.span(), version, entry);
            assert(
                attestation.payload.registry_version == self.registry_version.read(),
                'WrongVersion',
            );
            assert(attestation.payload.value == root, 'RootMismatch');

            // The batch may not change the key of anyone who signed for it.
            let mut bits = attestation.signature.node_bitmap;
            let mut slot: u32 = 0;
            while bits != 0 {
                if bits % 2 == 1 {
                    assert(*before.at(slot) == *after.at(slot), 'SignerNotShared');
                }
                bits = bits / 2;
                slot += 1;
            }
        }

        fn sync_providers(
            ref self: ContractState, attestation: Attestation, entries: Array<ByteArray>,
        ) {
            let ts = self
                ._require_sync_attestation(attestation, self.config.provider_log_source_id.read());
            // An ordinary round over a version this mirror holds, and the floor.
            let entry = self.registry_entries.read(attestation.payload.registry_version);
            if !entry.exists {
                reject(verify_codes::R_BAD_REGISTRY_VERSION);
            }
            require_floor(attestation, entry);
            require_ok(self._check_round(attestation, ts));

            assert(entries.len() != 0, 'EmptyBatch');
            let root = self._apply_entries(self.provider_log_root.read(), entries.span());
            assert(attestation.payload.value == root, 'RootMismatch');
            self._store_log(root, self.provider_log_entries.read() + entries.len());
        }

        fn get_mirror_config(self: @ContractState) -> MirrorConfig {
            self.config.read()
        }

        fn get_provider_log(self: @ContractState) -> (u32, u256) {
            (self.provider_log_entries.read(), self.provider_log_root.read())
        }
    }

    /// Packs `(version, node slot)` into one felt storage key.
    fn slot_key(version: u32, slot: u32) -> felt252 {
        let v: felt252 = version.into();
        v * SLOT_STRIDE + slot.into()
    }

    /// message = keccak256("MOLPHA_MESSAGE_V2" hash ‖ value ‖ source_id ‖ u32
    /// registry_version ‖
    ///                     u8 signatures_required ‖ u64 timestamp (unix ms) ‖ u64 node_bitmap
    ///                     ‖
    ///                     u32 provider_key_id)
    ///
    /// 121-byte preimage. Field order and the narrow widths are shared with
    /// `VerifierLib.constructMessage`, `compute_message_hash` (Rust) and the Go node client;
    /// changing either breaks every chain at once.
    fn construct_message(
        payload: AttestationPayload, node_bitmap: u64, provider_key_id: u32,
    ) -> u256 {
        let mut buf: ByteArray = "";
        append_u256_be(ref buf, MESSAGE_PREFIX());
        append_u256_be(ref buf, payload.value);
        append_u256_be(ref buf, payload.source_id);
        append_u32_be(ref buf, payload.registry_version);
        append_u8_be(ref buf, payload.signatures_required);
        append_u64_be(ref buf, payload.timestamp);
        append_u64_be(ref buf, node_bitmap);
        append_u32_be(ref buf, provider_key_id);
        keccak_bytes(@buf)
    }

    /// What the calldata alone can tell: a well-formed signature and the ordinary quorum rule.
    fn check_format(attestation: Attestation) -> u8 {
        let required = attestation.payload.signatures_required;
        let sig = attestation.signature;
        if required == 0 || sig.node_bitmap == 0 {
            return verify_codes::R_MALFORMED;
        }
        if sig.signature == 0 || sig.signature >= CURVE_ORDER_Q() {
            return verify_codes::R_MALFORMED;
        }
        // `is_address_sized` is not redundant: a felt252 is wider than an Ethereum address, and
        // hashing an oversized one would panic.
        if sig.commitment == 0 || !is_address_sized(sig.commitment) {
            return verify_codes::R_MALFORMED;
        }
        // The provider counts as one signer, like a node.
        let mut signers = bitmap::pop_count(sig.node_bitmap);
        if sig.provider_key_id != 0 {
            signers += 1;
        }
        if signers < required.into() {
            return verify_codes::R_MALFORMED;
        }
        verify_codes::R_OK
    }

    fn active_at(record: ProviderRecord, ts: u64) -> bool {
        record.active_from <= ts && (record.revoked_at == 0 || ts < record.revoked_at)
    }

    fn reject(code: u8) {
        core::panics::panic(array!['AttestationRejected', code.into()])
    }

    fn require_ok(code: u8) {
        if code != verify_codes::R_OK {
            reject(code);
        }
    }

    /// Enough node signers for the live nodes of `entry`, whose keys check the signature.
    fn require_floor(attestation: Attestation, entry: RegistryEntry) {
        assert(
            entry.live_nodes >= MIN_SIGNATURES_FLOOR.into()
                && bitmap::pop_count(
                    attestation.signature.node_bitmap,
                ) >= registry_sync::sync_floor(entry.live_nodes),
            'BelowSyncFloor',
        );
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        /// Everything about a well-formed round that does not depend on this chain's clock: its
        /// version is held here and accepted rounds at `ts`, its threshold is allowed, and the
        /// signature is valid. Returns a code and never panics.
        fn _check_round(self: @ContractState, attestation: Attestation, ts: u64) -> u8 {
            let version = attestation.payload.registry_version;
            let entry = self.registry_entries.read(version);
            if !entry.exists {
                return verify_codes::R_BAD_REGISTRY_VERSION;
            }
            if ts < entry.published_at {
                return verify_codes::R_NOT_YET_ACTIVE;
            }
            if !entry.is_latest {
                // A superseded version always has a stored successor, so `version + 1` exists.
                let successor = self.registry_entries.read(version + 1);
                // Widened so the end cannot overflow u64.
                let end: u128 = successor.published_at.into() + REGISTRY_GRACE_SECONDS.into();
                if ts.into() > end {
                    return verify_codes::R_VERSION_EXPIRED;
                }
            }
            if attestation.payload.signatures_required < entry.min_signatures {
                return verify_codes::R_BAD_QUORUM;
            }
            self._check_signature(attestation, version, ts)
        }

        /// The aggregate signature over the ordinary message, with the node keys of `version`.
        /// Returns a code and never panics.
        fn _check_signature(
            self: @ContractState, attestation: Attestation, version: u32, ts: u64,
        ) -> u8 {
            let sig = attestation.signature;
            let mut sum: Option<Secp256k1Point> = Option::None;
            // A stored key that is not a point. Solana admits none; it is a code rather than a
            // panic so that `verify` stays total. A vacant slot is reported first, as on the EVM.
            let mut not_a_point = false;

            if sig.provider_key_id != 0 {
                let record = self.provider_records.read(sig.provider_key_id);
                // An unknown key reads as zeros.
                if record.active_from == 0 || !active_at(record, ts) {
                    return verify_codes::R_BAD_QUORUM;
                }
                let key = self.provider_keys.read(sig.provider_key_id);
                sum = ec::new_point(key.x, key.y);
                not_a_point = sum.is_none();
            }

            let mut bits = sig.node_bitmap;
            let mut slot: u32 = 0;
            while bits != 0 {
                if bits % 2 == 1 {
                    let key = self._node_key(version, slot);
                    // `new_point(0, 0)` is the point at infinity, so an empty slot has to be caught
                    // first. This is the bitmap's only bound check.
                    if registry_sync::is_empty(key) {
                        return verify_codes::R_BAD_QUORUM;
                    }
                    match ec::new_point(key.x, key.y) {
                        Option::None => { not_a_point = true; },
                        Option::Some(point) => {
                            sum =
                                Option::Some(
                                    match sum {
                                        Option::None => point,
                                        Option::Some(acc) => ec::add(acc, point),
                                    },
                                );
                        },
                    }
                }
                bits = bits / 2;
                slot += 1;
            }
            if not_a_point {
                return verify_codes::R_BAD_AGGREGATE;
            }
            // `check_format` made sure some bit is set.
            let key = sum.unwrap();
            let (x, y) = ec::coords(key);
            // The sum is the point at infinity: the signers hold a key and its negation.
            if x == 0 && y == 0 {
                return verify_codes::R_BAD_AGGREGATE;
            }

            let message = construct_message(
                attestation.payload, sig.node_bitmap, sig.provider_key_id,
            );
            if !schnorr::verify_trusted_point(key, message, sig.signature, sig.commitment) {
                return verify_codes::R_BAD_SIGNATURE;
            }
            verify_codes::R_OK
        }

        /// What both kinds of batch require before the signature is checked: the pinned source,
        /// this chain's age limit, a well-formed signature, and the Molpha signer. Returns the
        /// attestation's time in seconds.
        fn _require_sync_attestation(
            self: @ContractState, attestation: Attestation, source_id: u256,
        ) -> u64 {
            assert(attestation.payload.source_id == source_id, 'WrongSource');
            let ts = attestation.payload.timestamp / MILLIS_PER_SECOND;
            let now = get_block_timestamp();
            assert(ts <= now, 'AttestationFromFuture');
            assert(now - ts <= self.config.max_age.read(), 'AttestationTooOld');
            require_ok(check_format(attestation));

            let key_id = attestation.signature.provider_key_id;
            // An unknown key reads as member 0; `_check_signature` refuses it.
            assert(
                key_id != 0 && self.provider_records.read(key_id).member_id == MOLPHA_SIGNER_ID,
                'MolphaSignatureMissing',
            );
            ts
        }

        /// The key in node slot `slot` at `version`; zeros when it is empty or past the last slot.
        fn _node_key(self: @ContractState, version: u32, slot: u32) -> PublicKey {
            let mut at = self.node_heads.read(slot);
            while at > version {
                at = self.node_previous.read(slot_key(at, slot));
            }
            self.node_keys.read(slot_key(at, slot))
        }

        /// All 64 slots of `version`.
        fn _node_table(self: @ContractState, version: u32) -> Span<PublicKey> {
            let mut table: Array<PublicKey> = array![];
            while table.len() < NODE_SLOTS {
                table.append(self._node_key(version, table.len()));
            }
            table.span()
        }

        /// Records that `version` put `key` in `slot`. Once per version and slot.
        fn _write_node(ref self: ContractState, version: u32, slot: u32, key: PublicKey) {
            let at = slot_key(version, slot);
            self.node_previous.write(at, self.node_heads.read(slot));
            self.node_heads.write(slot, version);
            // An unwritten entry already reads as an empty slot.
            if !registry_sync::is_empty(key) {
                self.node_keys.write(at, key);
            }
        }

        /// Applies the preimages on top of `version` and stores every version they lead to. Returns
        /// the last version's table and root.
        fn _apply_preimages(
            ref self: ContractState,
            mut table: Span<PublicKey>,
            mut preimages: Span<ByteArray>,
            mut version: u32,
            mut entry: RegistryEntry,
        ) -> (Span<PublicKey>, u256) {
            let mut root = self.registry_roots.read(version);
            let mut keys_hash = registry_sync::node_keys_hash(table);
            while let Option::Some(bytes) = preimages.pop_front() {
                let preimage = registry_sync::parse_preimage(
                    bytes, table, version, entry.published_at, entry.min_signatures,
                );
                entry.is_latest = false;
                self.registry_entries.write(version, entry);

                version = preimage.version;
                let mut writes = preimage.writes.span();
                if writes.len() != 0 {
                    table = registry_sync::apply_writes(table, writes).span();
                    keys_hash = registry_sync::node_keys_hash(table);
                    let (slot_count, live_nodes) = registry_sync::count_nodes(table);
                    entry.slot_count = slot_count;
                    entry.live_nodes = live_nodes;
                    while let Option::Some(write) = writes.pop_front() {
                        let (slot, key) = *write;
                        self._write_node(version, slot, key);
                    }
                }
                entry.is_latest = true;
                entry.min_signatures = preimage.min_signatures;
                entry.published_at = preimage.published_at;
                root =
                    registry_sync::registry_root(
                        root, version, entry.published_at, entry.min_signatures, keys_hash,
                    );
                self._store_version(version, root, entry);
            }
            self.registry_version.write(version);
            (table, root)
        }

        fn _store_version(ref self: ContractState, version: u32, root: u256, entry: RegistryEntry) {
            self.registry_entries.write(version, entry);
            self.registry_roots.write(version, root);
            self
                .emit(
                    RegistryAdvanced {
                        registry_version: version, root, published_at: entry.published_at,
                    },
                );
        }

        fn _store_log(ref self: ContractState, root: u256, entries: u32) {
            self.provider_log_root.write(root);
            self.provider_log_entries.write(entries);
            self.emit(ProviderLogAdvanced { entries, root });
        }

        /// Applies provider log entries after checking everything section 3 requires of them.
        /// Returns the log root after the last.
        fn _apply_entries(
            ref self: ContractState, mut root: u256, mut entries: Span<ByteArray>,
        ) -> u256 {
            while let Option::Some(bytes) = entries.pop_front() {
                match registry_sync::parse_entry(bytes) {
                    ProviderEntry::Add((key_id, active_from, member_id, key)) => self
                        ._add_provider_key(key_id, active_from, member_id, key),
                    ProviderEntry::Revoke((key_id, revoked_at)) => self
                        ._revoke_provider_key(key_id, revoked_at),
                }
                root = registry_sync::provider_log_root(root, bytes);
            }
            root
        }

        fn _add_provider_key(
            ref self: ContractState, key_id: u32, active_from: u64, member_id: u32, key: PublicKey,
        ) {
            // Widened, so the last id of all has no successor instead of an overflow.
            let next_id: u64 = self.provider_key_count.read().into() + 1;
            assert(key_id.into() == next_id, 'KeyIdNotNext');
            assert(active_from != 0, 'EntryWithoutTime');
            assert(!registry_sync::is_empty(key), 'EmptyProviderKey');
            assert(key_id != 1 || member_id == MOLPHA_SIGNER_ID, 'MolphaSignerMissing');

            self.provider_key_count.write(key_id);
            self
                .provider_records
                .write(key_id, ProviderRecord { member_id, active_from, revoked_at: 0 });
            self.provider_keys.write(key_id, key);
            if member_id == MOLPHA_SIGNER_ID {
                let count = self.molpha_key_count.read();
                self.molpha_key_ids.write(count, key_id);
                self.molpha_key_count.write(count + 1);
            }
            self.emit(ProviderKeyAdded { key_id, member_id, active_from });
        }

        fn _revoke_provider_key(ref self: ContractState, key_id: u32, revoked_at: u64) {
            assert(revoked_at != 0, 'EntryWithoutTime');
            let mut record = self.provider_records.read(key_id);
            assert(record.active_from != 0 && record.revoked_at == 0, 'KeyNotRevocable');
            let member_id = record.member_id;
            assert(
                member_id != MOLPHA_SIGNER_ID || self._has_other_molpha_key(key_id, revoked_at),
                'MolphaSignerMissing',
            );

            record.revoked_at = revoked_at;
            self.provider_records.write(key_id, record);
            self.emit(ProviderKeyRevoked { key_id, member_id, revoked_at });
        }

        /// Whether the Molpha signer has a key other than `key_id` that is active at `ts`. Newest
        /// first: during a rotation that is the first one looked at.
        fn _has_other_molpha_key(self: @ContractState, key_id: u32, ts: u64) -> bool {
            let mut i = self.molpha_key_count.read();
            loop {
                if i == 0 {
                    break false;
                }
                i -= 1;
                let other = self.molpha_key_ids.read(i);
                if other != key_id && active_at(self.provider_records.read(other), ts) {
                    break true;
                }
            }
        }

        fn _existing_entry(self: @ContractState, version: u32) -> RegistryEntry {
            let entry = self.registry_entries.read(version);
            assert(entry.exists, 'InvalidRegistryVersion');
            entry
        }
    }
}
