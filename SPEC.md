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
| `H_dkg(i, C0, R, cid)` | `LE_mod_L(BLAKE2b-512(CTX \|\| "dkg" \|\| len32BE(cid) \|\| cid \|\| Ser(i) \|\| C0 \|\| R))` | Scalar in $[0, L-1]$ |

> **Critical Nano compatibility rule:** `H2` MUST NOT include a domain-separation prefix because Nano L1 nodes verify:
> $$[z]B = R + [\text{BLAKE2b-512}(R \parallel Y \parallel \text{hash}) \bmod L] \cdot Y$$

## 4. Key Generation

### 4.1 2-Round Pedersen DKG (Recommended)
RFC 9591 leaves distributed key generation out of scope. This is the DKG of the original FROST paper (Komlo and Goldberg, ePrint 2020/852) plus a confirmation step. Every ceremony uses a fresh ceremony ID `cid`.

1. **Round 1:** Each participant $i \in \{1..n\}$ samples a degree $(t-1)$ polynomial $f_i(x) = \sum_{k=0}^{t-1} a_{i,k} x^k$, broadcasts Feldman VSS commitments $C_{i,k} = [a_{i,k}]B$, and attaches a Schnorr PoK $(R_i, z_i)$ bound to $i$, $C_{i,0}$, and `cid` using `H_dkg`. The package is broadcast together with a fresh X25519 public key in a message signed by the participant's pinned identity key (section 4.3).
2. **Round 2:** Each participant verifies every peer's commitment count, strict point encoding, and PoK (attributing faults via `FrostBlameError`), then sends $s_{i \to j} = f_i(j) \bmod L$ over an encrypted peer channel (`X25519 + HKDF-SHA256 + AES-256-GCM`) and zeroes its secret polynomial.
3. **Finalize:** Each participant verifies every received share $[s_{j \to i}]B \stackrel{?}{=} \sum_{k=0}^{t-1} [i^k] C_{j,k}$ (attributing faults via `FrostBlameError`), sets $s_i = \sum_{j=1}^n s_{j \to i} \bmod L$, and computes group key $Y = \sum_{j=1}^n C_{j,0}$ and verifying shares $Y_m$. The result is *pending*: no address is released.
4. **Confirm:** Each participant computes the transcript digest

   `BLAKE2b-256(LP(CTX || ":dkg-transcript:v1") || LP(cid) || BE32(t) || BE32(n) || P_1 || ... || P_n)`

   where `LP(x) = BE32(len(x)) || x` and `P_j = BE32(j) || C_{j,0} || ... || C_{j,t-1} || R_j || z_j`, signs it with its identity key, and broadcasts it. The key and its Nano address MUST NOT be used until the signed digests of **all** $n$ participants have been verified and are equal.

   - A participant MUST have its share in durable storage before it sends its confirmation. Others may release and fund the address right after, so a later crash must not lose the share.
   - A participant MUST sign at most one digest per `cid`.
   - Invalid messages are ignored. A participant counts as confirmed if **any** validly signed confirmation from it matches, even when conflicting ones exist: confirmations travel over an untrusted relay, and their sender can equivocate on them too.
   - On a missing or conflicting confirmation the address is withheld and the share MUST be kept. Another participant may already hold matching confirmations from everyone. Destroying the share would then hand the funds to the others.
   - A participant that finishes SHOULD forward the full set of confirmations to all others, and the address SHOULD NOT be funded until every participant reports that it finished and stored its share.
   - After sending its confirmation, a participant may discard the share only if it knows that an honest participant signed a different digest and will never sign this one. A conflicting digest from a suspected participant is not evidence of that.

Comparing only the group public key or address is **not** enough. A participant can keep $C_{j,0}$ fixed while sending different higher commitments, with matching shares, to different peers. Every local check then passes and all addresses agree, but honest participants' shares do not combine, and that participant gains a veto over the funds.

**Why this is safe.** An honest participant $A$ releases the address only with a matching signature from every other participant. Hence every honest participant $B$ holds the same transcript as $A$, has verified its share against it, and stored that share before signing. $B$ may still lack a confirmation that another member withholds, but $A$ holds that confirmation and can forward it. What remains outside the protocol: a member that signs without having stored its share, storage lost later, and members that finish but refuse to forward. The last case blocks $B$ from finishing but does not lose its share.

### 4.2 Trusted Dealer
For splitting an existing Nano key or quick prototyping, `trustedDealerKeygen` performs Shamir secret sharing directly. Do not use a single dealer for high-value custody.

- The dealer publishes $C_k = [a_k]B$ for $k = 0..t-1$ as `vssCommitment`. Each participant MUST verify $[s_i]B = \sum_k [i^k] C_k$ and $Y = C_0$ (`receiveDealerShare`).
- Participants then run the confirmation of section 4.1 over the digest `BLAKE2b-256(LP(CTX || ":dealer-commitment:v1") || LP(cid) || BE32(t) || BE32(n) || C_0 || ... || C_{t-1})`, because a dealer could give them different polynomials. The rules on storing, keeping, and forwarding apply unchanged. The dealer itself MUST NOT fund a new address or delete its shares before it has verified a matching confirmation from every participant.
- An existing 32-byte Nano private key `k` maps to the scalar `LE(clamp(BLAKE2b-512(k)[0..32])) mod L`. The raw key is not a scalar. The expected address is mandatory and must match.
- The original private key and its seed keep full, single-party control of the account.

### 4.3 Signed Broadcasts
The relay is untrusted, and the sender ID that it attaches to a message is not authenticated. Broadcasts are signed with long-term Ed25519 (SHA-512) identity keys exchanged out-of-band. The signature covers

`LP("nano-frost:signed-message:v1") || LP(cid) || LP(from) || LP(kind) || LP(payload)`

with `from` in decimal. Receivers MUST check `cid`, `from`, and `kind` against what they expect. Kinds used by this library are `dkg-round1` and `key-confirmation`; applications should also sign their signing commitments (`signCeremonyMessage`).

## 5. Two-Round Signing

1. **Round 1:** Each signer samples $(d_i, e_i)$ via `H3(rand(32) || s_i)` and publishes $(D_i, E_i) = ([d_i]B, [e_i]B)$.
2. **Round 2:** Each signer **immediately consumes and destroys** its nonce object before validating inputs. With canonically sorted commitments `CL`, binding factors $\rho_i = H_1(Y \parallel H_4(m) \parallel H_5(CL) \parallel \text{Ser}(i))$, group commitment $R = \sum (D_j + [\rho_j]E_j)$, challenge $c = H_2(R \parallel Y \parallel m)$, and Lagrange coefficient $\lambda_i$, signer computes:
   $$z_i = d_i + e_i \rho_i + \lambda_i s_i c \bmod L$$
3. **Aggregation:** Coordinator verifies every partial share $[z_i]B \stackrel{?}{=} D_i + [\rho_i]E_i + [\lambda_i c]Y_i$ (throwing `FrostBlameError` on failure), sums $z = \sum z_i \bmod L$, and verifies the final 64-byte signature $(R \parallel z)$ against $Y$.

### 5.1 Validating Nano Blocks
A block hash says nothing about its effect: the same operation can send 1 raw or empty the account. Each signer MUST rebuild the hash from the block fields, check that `account` is the group account, and compute the amount from a `previousBlock` whose own hash equals `previous`. It then compares kind, amount, destination or source, and any representative change with what its user approved. `signNanoBlockRound2` does this. `signRound2` signs an opaque message and is unsafe for blocks supplied by someone else. The source amount of a receive is not checked here: the network rejects a receive whose amount does not match its source.

## 6. Security Notes

- **Never reuse nonces:** `FrostSigningNonces.consume()` burns nonces before validation so forced errors cannot trigger nonce reuse.
- **Channel security:** DKG Round 2 shares MUST be sent inside `EncryptedPeerEnvelope` using X25519 public keys authenticated by the pinned identity keys (`expectedSenderPubKey` is required by default in `decryptPeerMessage`).
- **Forward secrecy:** envelopes use static X25519 on both sides, so secrecy after a later key leak depends on generating the X25519 key per ceremony and discarding it afterwards. Identity keys only sign, so leaking one does not expose earlier shares.
- **Equivocation:** detected by the confirmation in section 4.1, never by comparing addresses alone. Equivocation on the confirmations themselves can delay a participant but must never make it discard its share.
- **Fault attribution:** invalid commitments, proofs, and shares throw `FrostBlameError`. A transcript mismatch lists the participants whose digest differs, but does not prove who equivocated.
- **Side channels:** `bigint` arithmetic is not constant-time and JavaScript cannot guarantee that secrets are erased from memory.
- **Not audited:** Do not custody high-value mainnet funds until independently cryptographically audited.
