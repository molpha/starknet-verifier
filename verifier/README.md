# Molpha StarkNet Verifier

A faithful Cairo port of the Molpha EVM `Verifier.sol`. It verifies the **same**
Molpha PoP-Schnorr aggregate signatures over secp256k1, so a payload signed once
by the Molpha node network verifies on both EVM and StarkNet.

The Molpha signed message deliberately omits `chainId`, which is what makes one
signature valid on every chain. This contract reproduces the EVM verification
pipeline exactly:

```
message         = keccak256("MOLPHA_MESSAGE_V1" ‖ value ‖ sourceId ‖ u32(registryVersion)
                            ‖ u8(signaturesRequired) ‖ u64(timestamp, unix ms)
                            ‖ signersBitmap)                                   141 bytes
X_coalition     = Σ Xᵢ   for each signer i in signersBitmap   (plain EC sum)
challenge e     = keccak256(Pₓ ‖ Pₚ ‖ message ‖ commitment) mod Q               85 bytes
accept iff        ethAddress(s·G − e·X_coalition) == commitment
```

The message field order and the narrow widths (`u32` / `u8` / `u64`, not padded
words) are load bearing. They are shared with `VerifierLib.constructMessage`,
the Rust verifier's `compute_message_hash` and the Go node client's
`buildMessage`; changing any of them breaks every chain at once.

The EVM library implements the final check with the Chronicle/Scribe
`ecrecover` trick (which recovers exactly the point `s·G − e·P`). StarkNet has
native secp256k1 syscalls, so this port computes `s·G − e·P` directly and
compares its Ethereum address to the commitment — mathematically identical, no
`ecrecover` needed.

## Source mapping

| EVM (`molpha-core-contracts/src`) | Cairo (`src`) |
|---|---|
| `Verifier.sol` | `verifier.cairo` (the `Verifier` contract) |
| `libs/VerifyCodes.sol` | `verify_codes.cairo` |
| `interfaces/IVerifier.sol` | `interface.cairo` |
| `libs/LibSchnorr.sol` | `schnorr.cairo` |
| `libs/LibSecp256k1.sol` | `secp256k1_utils.cairo` (native syscalls + helpers) |
| `libs/BitmapLib.sol` | `bitmap.cairo` |
| SSTORE2 pubkey blob + `PubkeyBlobLib.sol` | per-`(version, index)` storage maps in `verifier.cairo` |
| `abi.encodePacked` + `keccak256` | `byte_utils.cairo` |

### Storage model

The EVM contract keeps one immutable SSTORE2 blob per registry version. This
port mirrors that with per-`(version, index)` coordinate maps, index 0 holding
the running plain-sum aggregate key and indices `1..=nodeCount` the key slots.
Every `add_node` / `remove_node` creates a new immutable version, copying the
prior set forward, so historical rounds stay permanently verifiable — exactly
the EVM guarantee.

Slots are stable. `remove_node` zeroes the node's slot (a hole) instead of
moving the last node into it, so every other node keeps the bit it signs with;
`add_node` takes the lowest hole, else the slot after the last. `nodeCount` is
the number of slots, holes included, and trailing holes are trimmed. `verify`
accepts any quorum of live slots: committee selection is not checked, and a set
bit past the last slot or on a hole is `R_BAD_QUORUM` (7).

The internal `+1` offset is fully compensated: the k-th registered node lands at
storage index `k + 1`, and bit `k` of `signersBitmap` reads index `k + 1`. Bit
`i` therefore names the same node as blob element `i` on EVM. The bitmap itself
is 0-based on every chain.

Bits `0..63` are node slots (`add_node` refuses a 65th node with
`'Max nodes reached'`), and bit `64 + p` is provider slot `p`. Provider keys
are not in the node table: each provider slot has a record (`provider_heads`)
holding its key, its provider id and the versions it signs for (`from_version`
inclusive, `to_version` exclusive, 0 while it is live), and the records a slot
held before (`provider_history`, oldest first). `add_provider(slot, key, pop,
id)` takes an empty slot `1..191` (slot 0 is reserved for the Molpha signer)
with a proof of possession over `keccak256("MOLPHA_PROVIDER_POP_V1")`, and
`remove_provider(slot)` closes the slot's record. Each publishes a version whose
`keys_version` names the version that holds the node table, so the node table is
not copied; a node change copies the node table and leaves the provider records
as they are. `get_total_nodes` and `get_aggregate_key` cover nodes only. Every
set bit counts toward `signatures_required` and adds its key to the aggregate;
more than one provider bit is `R_BAD_QUORUM`, checked before the threshold, and
so is a provider bit whose slot no record covers at the attestation's version.
`verify_provenance` runs `verify`, then reads the provider record covering the
attestation's own version and requires that it was registered under the given
id (`R_PROVIDER_ABSENT`, `0xF4`, otherwise). Keys and provider ids are never
reused. `tests/provider_vectors.cairo` holds the Cairo verifier to the Rust
verifier's provider vectors, which the EVM verifier runs too.

Each version also carries its own `activates_at` and `is_latest`, which bound
the window a version is usable in: historical *rounds* stay verifiable forever, but historical
*versions* stop being usable 60 seconds after their successor activates, so the
effective trust set is not the union of every node set that ever existed.

### `verify` never reverts

`verify(attestation, max_age) -> (bool, u8)` is a total function; every failure
is a code, not a panic. This matters because consumers call it through a
contract syscall, where a panic aborts the caller's whole transaction — over
conditions like a registry mirror lagging one version, which are transient and
expected. The codes are shared with the EVM and Solana verifiers and are
append-only.

Keeping it total is a real constraint on the implementation: `derive` returns an
`Option` rather than asserting, oversized commitments are rejected before they
reach `append_word`, and the aggregate-at-infinity case is a returned code. The
`curve_assumptions.cairo` tests pin the StarkNet syscall behaviour that makes
the last one possible without a pre-check.

### The one deliberate divergence

`add_node`'s proof-of-possession domain separator hashes the contract address.
The EVM hashes `address(this)` (20 bytes); StarkNet hashes
`get_contract_address()` (32 bytes). PoP is checked **only at registration** and
is never part of `verify`, so this does not affect cross-chain payload
verification — a node simply produces a separate PoP per chain at registration.

## Cross-chain parity tests

`tests/` drives the port with golden vectors produced by the Molpha EVM stack.
`tests/fixtures.cairo` is **generated** from
`molpha-core-contracts/test/fixtures/{fixture,attestation}.json` by
`../scripts/gen_fixtures.mjs`, so the Cairo suite is checked against the same
bytes the Solidity and Rust suites are, and the generator re-derives the message
hash as a self-check before writing. Regenerate with
`node scripts/gen_fixtures.mjs` from the repo root.

- `curve_assumptions.cairo` — pins the secp256k1 syscall behaviour at the point
  at infinity, which `verify`'s totality depends on.
- `parity.cairo` — keccak/encoding parity, field width and order sensitivity,
  and acceptance of unmodified EVM-produced signatures.
- `e2e.cairo` — deploys the contract, registers the fixture nodes through the
  real `add_node` path (each gated by a freshly produced PoP), then drives
  `verify` end-to-end: the EVM golden payloads and both `attestation.json`
  cases with their expected reason codes, every reachable failure code,
  adversarial calldata, freshness windows, and registry activation/expiry.

## Build & test

```bash
scarb build      # compiles the Verifier contract class
snforge test     # runs curve, parity, e2e, and benchmark tests
scarb run bench  # gas benchmarks (see tests/benchmarks.cairo)
```

### Gas benchmarks

`tests/benchmarks.cairo` measures L2 gas per contract selector using snforge's
`--gas-report`. Each benchmark test calls the function under measurement once
(after setup), so the report shows min / max / avg across scenarios:

```bash
scarb run bench
# consolidated table (all selectors in one test):
snforge test bench_gas_snapshot --gas-report
# verify cost vs signer count (3 / 5 / 9 / 12 / 18):
snforge test bench_verify_signer_scaling --gas-report
# provider signers (registry ops beside a provider in slot 1 / 191, provider rounds):
snforge test bench_provider --gas-report
# one scenario alone (a shared run mixes setup calls into min / max):
snforge test verifier_tests::benchmarks::bench_remove_node --exact --gas-report
```

Add `--trace-components gas` to see per-test call traces. Current numbers live
in the repo README, so there is one place to update when they move.

Requires Scarb 2.18 and `snforge` 0.64 (the README figures were taken with 0.65, which reads about 0.6% higher). Stay on Scarb 2.18 (Sierra 1.8.0) for
deploys: Sepolia RPC nodes currently fail fee estimation for Sierra 1.10.0
classes (Scarb 2.22) with JSON-RPC `-32603 Internal error`.
