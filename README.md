Molpha Starknet Verifier

Verify threshold-signed external data on Starknet using the same payload accepted by Molpha’s EVM and Solana verifiers.

The Molpha Starknet Verifier is the Cairo implementation of Molpha’s verification library. It allows Starknet applications to verify external data that has been independently fetched and threshold-signed by the Molpha network—without bridges, relayers, or Starknet-specific oracle infrastructure.

One signature. Every chain.

⸻

Status

Dzembronia (A4) testnet

This repository is under active development. The current testnet release is Dzembronia (A4), live since
2026-11-30.

	
Network	Starknet Sepolia
Audit	Not yet audited
Production Ready	No
Compatibility	EVM • Solana • Starknet

⸻

Why Molpha?

Most oracle networks operate separate infrastructure for every blockchain they support.

Molpha takes a different approach.

Data is fetched once by independent verifier nodes, threshold-signed into a common payload, and then verified natively on every supported virtual machine.

The Starknet verifier is one piece of that architecture.

                HTTP / API
                    │
                    ▼
         Molpha Verifier Network
      (independent verification)
                    │
                    ▼
       Threshold-signed payload
            ┌────────┼────────┐
            ▼        ▼        ▼
          EVM     Solana   Starknet

⸻

Features

* Native Cairo implementation
* Cross-chain compatible payload format
* Threshold Schnorr signature verification
* Historical registry versioning
* Stable registry slots (a removed node leaves a hole; nobody else moves)
* Aggregate public key reconstruction
* Proof-of-Possession (PoP) node registration
* Stateless verification API

⸻

Design goals

The verifier is designed around a small set of principles:

* Cross-chain consistency — identical verification logic across supported VMs.
* Deterministic execution — identical payloads produce identical results everywhere.
* Historical correctness — previously signed payloads remain verifiable forever.
* Minimal integration surface — applications only need to verify a signed payload.
* No bridge assumptions — verification happens entirely on Starknet.

⸻

Verification flow

1. Molpha verifier nodes independently fetch external data.
2. A threshold of nodes signs the canonical payload.
3. The payload is submitted to Starknet.
4. The verifier reconstructs the aggregate public key.
5. The Schnorr signature is verified.
6. Consumer contracts trust the payload if verification succeeds.

⸻

Signed payload

Every verifier reconstructs the same keccak256 preimage from the same calldata.
The field order and the narrow integer widths are load bearing — a `u32`
`signaturesRequired`, or `value` in any position but the first, produces a
perfectly well-formed digest that simply never matches the one the nodes signed.

message = keccak256(
    keccak256("MOLPHA_MESSAGE_V1")   32 bytes
    value                            32
    sourceId                         32
    registryVersion       uint32 BE   4
    signaturesRequired    uint8        1
    timestamp             uint64 BE    8   (unix MILLISECONDS)
    signersBitmap         uint256 BE  32
)                                   = 141 bytes

`chainId` is deliberately absent: one signing ceremony produces one payload that
verifies everywhere. `signersBitmap` is 0-based — bit `i` is key slot `i` of that
registry version. Bits `0..63` are nodes and bit `64 + p` is provider slot `p`
(slots `1..191`; 0 is reserved for the Molpha signer). Provider keys are kept
apart from the node table, in records that name the versions each key signs
for. A provider bit counts toward `signaturesRequired` like a node bit, at most one provider bit may be set
(`R_BAD_QUORUM`), and `verify_provenance(attestation, max_age, provider_id)` ties
that bit to a stable provider id (`R_PROVIDER_ABSENT`, `0xF4`, otherwise).

⸻

Verification result

verify(attestation, max_age) -> (success, code)

`verify` is a total function. It never reverts, for any calldata, so a consumer
batching several payloads cannot lose all of them to one malformed input, and a
registry mirror that lags by a version reports that fact instead of aborting the
caller's transaction. The codes are shared with the EVM and Solana verifiers and
are append-only — never renumber them.

Code	Meaning
0	OK
2	Unknown registry version
3	Malformed input
4	Registry version not yet active at this timestamp
5	Registry version expired (superseded, past the 60s grace window)
7	A signer bit names no registered node (past the last slot, or on a removed node's slot)
8	Aggregate public key is the point at infinity
9	Schnorr signature invalid
10	Payload older than the caller's `max_age` (seconds, compared on `timestamp / 1000`)

Codes 1 and 6 are reserved for mechanisms this implementation does not have; they
exist so the numbering can never shift under them.

`max_age` of `0` disables the freshness check entirely. That is not a neutral
default: a stateless verifier accepts a correctly signed payload forever, so
replay and ordering policy belong to the consuming contract.

⸻

Cross-chain compatibility

Unlike traditional oracle deployments, Molpha does not require a separate oracle network for every execution environment.

The same threshold-signed payload verifies natively across every supported verifier implementation.

Chain	Status
Starknet	✅
EVM	✅
Solana	✅

This enables developers to reuse the same verification model regardless of execution environment.

⸻

Historical registry versioning

Node membership changes never invalidate existing signatures.

Every registry update creates a new immutable registry version while preserving all previous public keys.

Each signed payload references the registry version it was produced against, allowing historical payloads to remain verifiable indefinitely.

⸻

Running locally

Build the contracts:

scarb build

Run the test suite:

snforge test

⸻

Test coverage

The repository includes tests for:

* Threshold signature verification
* Registry versioning, activation and expiry
* Node registration and lifecycle status
* Node removal with an index witness
* Proof-of-Possession validation
* Aggregate public key reconstruction
* Payload tampering
* Message encoding, including field width and order sensitivity
* Reason-code parity with the EVM verifier
* Totality: `verify` returns a code rather than panicking, on any calldata
* Cross-chain parity against the EVM golden vectors

The golden fixtures in `verifier/tests/fixtures.cairo` are generated from the EVM
verifier's own test vectors by `scripts/gen_fixtures.mjs`, so the Cairo suite is
checked against the same bytes the Solidity and Rust suites are. Regenerate with:

node scripts/gen_fixtures.mjs

⸻

Benchmarks

L2 gas measured with snforge 0.65 (each benchmark run alone: `snforge test verifier_tests::benchmarks::<name> --exact --gas-report`). snforge 0.65 reads about 0.6% higher than 0.64 on the same code, so compare figures only within one snforge version.

Baseline fixture: 12 nodes, signatures_required=5, 7 signers in bitmap. Committee selection is not part of `verify`.

Operation	L2 gas
verify (success)	~21,564,756
verify (tampered)	~21,564,856
add_node (first)	~21,915,252
add_node (12th)	~26,879,552
remove_node (slot 4 of 12)	~5,759,475

`add_node` and `remove_node` each publish a new registry version and copy the previous node table forward, so their cost grows with the table's length (at most 64 slots). That is the price of keeping every historical snapshot immutable. Holes are not copied (a new version's unwritten slots already read as holes), but every slot up to the end of the table is still read once.

Verify cost vs signer count (18-node registry, signers are the lowest N live slots):

Signers	L2 gas
3	20,647,652
5	21,090,814
9	21,976,868
12	22,641,476
18	23,970,692

Cost grows with the signer count, because aggregation and Schnorr verification are all that is left.

Provider signers (12 nodes, one provider with id 7; `bench_provider_*`):

Operation	Provider slot 1	Provider slot 191
verify, 5 nodes (reference)	21,091,564	21,091,564
verify, 4 nodes + provider	21,135,330	21,137,000
verify_provenance, 4 nodes + provider	21,317,940	21,320,340
provider_id_at	—	203,330
add_provider	21,790,942	21,790,942
remove_provider	1,278,865	1,278,865
add_node (12th, beside the provider)	26,879,552	26,879,552
remove_node (slot 4, beside the provider)	5,759,475	5,759,475

A provider's slot number costs nothing: its key is a record of its own, not a slot in the node table, so node changes never copy it and a provider change never copies the node table (the new version points back at the version that holds it). A provider round reads the slot's current record; a round signed at a version an older key covered walks the slot's history back, newest first (slot 1 held by three keys in turn, 4 nodes + provider):

Round at the version of	L2 gas
the current key	21,135,330
the key before it (1 history entry)	21,363,430
the key before that (2 history entries)	21,510,760

Re-run from `verifier/`:

scarb run bench
snforge test bench_gas_snapshot --gas-report
snforge test bench_verify_signer_scaling --gas-report
snforge test bench_provider --gas-report

⸻

⸻

Deployment

Configure your environment:

export STARKNET_RPC_URL=...
export PROTOCOL_ADMIN=...          # constructor admin address

The deploying account comes from your sncast configuration (`snfoundry.toml`),
not from environment variables.

Deploy to Starknet Sepolia:

./scripts/deploy_testnet.sh

Deployed verifiers:

| Network | Address | Source |
|---------|---------|--------|
| Starknet Sepolia | `0x0134f5bf69aac953b62b3589f87f771c723f310c3c367af7cf1c86b048b764b4` | commit `2fd38d6`, the stable-slots verifier of Dzembronia (A4) |
| Starknet Sepolia | `0x032b9f47f12189668b94a5d62fb7d60f968ed0dbaf22090649d1d7a91d79cc38` | earlier verifier, replaced; do not use |

The node set of a deployed verifier is copied from the Solana registry by its admin; nothing syncs it.

Register a node (derives the compressed key, builds the proof-of-possession, and
invokes `add_node`):

./scripts/add_node.sh

⸻

Security

This implementation has not been independently audited.

It is intended for development, testing, and evaluation on testnets.

Please report security vulnerabilities privately before public disclosure. See SECURITY.md.

⸻

Related repositories

* Molpha Protocol
* Molpha EVM Verifier
* Molpha Solana Verifier
* Molpha SDK

⸻

License

Apache License 2.0
