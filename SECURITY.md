# Security Policy

## Status

The Molpha Starknet Verifier is currently a **testnet implementation** deployed on Starknet Sepolia for the Dzembronia (A4) release.

The contracts have **not** completed an independent security audit and should not be used to secure production assets.

---

# Reporting a vulnerability

Please report security issues privately.

**Email**

security@molpha.io

If email is unavailable, contact the team through the official Molpha repository or website.

Please do **not** disclose vulnerabilities publicly before they have been investigated.

---

# What to include

A good report should include:

- description of the issue
- affected contract(s)
- reproduction steps
- proof of concept (preferred)
- impact assessment
- suggested mitigation (optional)

---

# Response process

We aim to:

- acknowledge reports within 3 business days
- investigate and validate the issue
- develop and test a fix
- coordinate responsible disclosure
- credit reporters when appropriate

---

# Supported versions

| Version | Supported |
|---------|-----------|
| Dzembronia (A4) testnet, `0x0134f5bf…b764b4` on Sepolia | ✅ |
| Older commits | ❌ |

---

# Scope

Examples include (but are not limited to):

- signature verification bypass
- registry sync accepted without the required signers
- malformed payload acceptance
- registry corruption
- aggregate public key manipulation
- replay attacks
- denial-of-service vectors
- cryptographic implementation issues
- integer overflows
- authorization bugs

General code quality issues and feature requests should be submitted as GitHub issues instead.

---

# Out of scope

The following are generally out of scope:

- issues in third-party dependencies
- vulnerabilities requiring compromised node keys
- denial-of-service against public RPC providers
- social engineering
- spam
- test-only code
- documentation mistakes

---

# Cryptography

Please include references to relevant papers or standards whenever reporting cryptographic issues.

The verifier is based on:

- BIP-340 Schnorr signatures
- plain-sum aggregate keys; Solana checks a proof of possession for every key
- Starknet elliptic curve primitives

---

# Disclosure

Please allow us reasonable time to investigate and deploy fixes before publicly disclosing any vulnerability.

Coordinated disclosure helps protect developers and users integrating the protocol.