# `FROST-ED25519-BLAKE2B-NANO-v1` Specification

This document specifies the FROST (Flexible Round-Optimized Schnorr Threshold, RFC 9591) ciphersuite instantiated for the **Nano (XNO)** L1 network.

## 1. Motivation

Nano uses **Ed25519 with BLAKE2b-512** (instead of SHA-512) for state block signatures. Standard RFC 9591 `FROST(Ed25519, SHA-512)` signatures are **not** valid on Nano.

This ciphersuite produces standard 64-byte `(R || z)` signatures that are **cryptographically indistinguishable** from single-key Nano signatures—enabling $t$-of-$n$ escrow, multisig treasuries, and social recovery with **zero L1 protocol changes**.

## 2. Parameters

- **Identifier:** `FROST-ED25519-BLAKE2B-NANO-v1`
- **Curve / Group:** Edwards25519 prime-order subgroup $\mathbb{G}$ of order $L = 2^{252} + 27742317777372353535851937790883648493$
- **Field prime:** $p = 2^{255} - 19$
- **Base point:** Standard Ed25519 base point $B$
- **Scalar encoding:** 32-byte little-endian unsigned integer strictly $< L$
- **Point encoding:** 32-byte canonical compressed Edwards25519 ($y < p$, negative zero $x = 0, \text{sign} = 1$ rejected, identity rejected, prime-order subgroup enforced via `isTorsionFree()`)
- **Participants:** Integer identifiers $i \in [1, 255]$, threshold $2 \le t \le n \le 255$

## 3. Hash Functions

Let `CTX = utf8("FROST-ED25519-BLAKE2B-NANO-v1")`.

| Function | Definition | Output |
|---|---|---|
| `H1(m)` | `LE_mod_L(BLAKE2b-512(CTX \|\| "rho" \|\| m))` | Scalar in $[0, L-1]$ |
| **`H2(m)`** | **`LE_mod_L(BLAKE2b-512(m))` (NO prefix!)** | Scalar in $[0, L-1]$ |
| `H3(m)` | `LE_mod_L(BLAKE2b-512(CTX \|\| "nonce" \|\| m))` | Scalar in $[0, L-1]$ |
| `H4(m)` | `BLAKE2b-512(CTX \|\| "msg" \|\| m)` | 64 bytes |
| `H5(m)` | `BLAKE2b-512(CTX \|\| "com" \|\| m)` | 64 bytes |
| `H_dkg(i, C0, R [, cid])` | `LE_mod_L(BLAKE2b-512(CTX \|\| "dkg" \|\| [len32BE(cid) \|\| cid \|\|] Ser(i) \|\| C0 \|\| R))` | Scalar in $[0, L-1]$ |

> **Critical Nano compatibility rule:** `H2` MUST NOT include a domain-separation prefix because Nano L1 nodes verify:
> $$[z]B = R + [\text{BLAKE2b-512}(R \parallel Y \parallel \text{hash}) \bmod L] \cdot Y$$

## 4. Key Generation

### 4.1 2-Round Pedersen DKG (Recommended)
1. **Round 1:** Each participant $i \in \{1..n\}$ samples a degree $(t-1)$ polynomial $f_i(x) = \sum_{k=0}^{t-1} a_{i,k} x^k$, broadcasts Feldman VSS commitments $C_{i,k} = [a_{i,k}]B$, and attaches a Schnorr PoK $(R_i, z_i)$ bound to $i$ and $C_{i,0}$ using `H_dkg`.
2. **Round 2:** Each participant verifies every peer's commitment count, strict point encoding, and PoK (attributing faults via `FrostBlameError`), then sends $s_{i \to j} = f_i(j) \bmod L$ over an encrypted peer channel (`X25519 + HKDF-SHA256 + AES-256-GCM`) and zeroes its secret polynomial.
3. **Finalize:** Each participant verifies every received share $[s_{j \to i}]B \stackrel{?}{=} \sum_{k=0}^{t-1} [i^k] C_{j,k}$ (attributing faults via `FrostBlameError`), sets $s_i = \sum_{j=1}^n s_{j \to i} \bmod L$, computes group key $Y = \sum_{j=1}^n C_{j,0}$, Nano address `nano_...`, and verifying shares $Y_m$.

### 4.2 Trusted Dealer
For migrating an existing Nano key scalar or quick prototyping, `trustedDealerKeygen` performs Shamir secret sharing directly. Do not use a single dealer for high-value custody.

## 5. Two-Round Signing

1. **Round 1:** Each signer samples $(d_i, e_i)$ via `H3(rand(32) || s_i)` and publishes $(D_i, E_i) = ([d_i]B, [e_i]B)$.
2. **Round 2:** Each signer **immediately consumes and destroys** its nonce object before validating inputs. With canonically sorted commitments `CL`, binding factors $\rho_i = H_1(Y \parallel H_4(m) \parallel H_5(CL) \parallel \text{Ser}(i))$, group commitment $R = \sum (D_j + [\rho_j]E_j)$, challenge $c = H_2(R \parallel Y \parallel m)$, and Lagrange coefficient $\lambda_i$, signer computes:
   $$z_i = d_i + e_i \rho_i + \lambda_i s_i c \bmod L$$
3. **Aggregation:** Coordinator verifies every partial share $[z_i]B \stackrel{?}{=} D_i + [\rho_i]E_i + [\lambda_i c]Y_i$ (throwing `FrostBlameError` on failure), sums $z = \sum z_i \bmod L$, and verifies the final 64-byte signature $(R \parallel z)$ against $Y$.

## 6. Security Notes

- **Never reuse nonces:** `FrostSigningNonces.consume()` burns nonces before validation so forced errors cannot trigger nonce reuse.
- **Channel security:** DKG Round 2 shares MUST be sent inside `EncryptedPeerEnvelope` using pinned X25519 peer public keys (`expectedSenderPubKey` is required by default in `decryptPeerMessage`). After DKG completes, participants MUST verify equality of the resulting `groupPublicKey` / `groupAddress` out-of-band to detect relay equivocation.
- **Not audited:** Do not custody high-value mainnet funds until independently cryptographically audited.
