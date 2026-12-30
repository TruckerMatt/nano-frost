# nano-frost

**FROST $t$-of-$n$ Threshold Signatures (RFC 9591) over Ed25519-BLAKE2b-512 for Nano (XNO).**

Enable 2-of-3 escrow, DAO/team multisig treasuries, and social recovery wallets on Nano **with zero L1 protocol changes**. Aggregated signatures are standard 64-byte `(R || z)` Nano Ed25519-BLAKE2b-512 signatures verified directly by Nano nodes and `nanocurrency-web`.

> [!WARNING]
> **Security Disclaimer:** This implementation has undergone automated code and cryptographic review passes, but has **not** received a formal third-party cryptographic audit. Do not use it to custody high-value mainnet funds without an independent audit.

## Features

- **Standard Nano L1 Compatibility** — `H2` uses raw `BLAKE2b-512(R || Y || hash) mod L` with no domain prefix so `tools.verifyBlock()` and Nano nodes accept every signature natively.
- **Full 2-Round Pedersen DKG** — No single party ever knows the full private key. Includes Schnorr proofs of knowledge and Feldman VSS verification with identifiable aborts (`FrostBlameError`).
- **Trusted Dealer Keygen** — Optional Shamir secret sharing for migrating an existing Nano private scalar or quick prototyping.
- **Burn-Before-Validate Nonces** — `FrostSigningNonces` uses private fields, `toJSON()` redaction, and permanently destroys nonces on `consume()` *before* validating inputs to prevent nonce-reuse key extraction.
- **Identifiable Aborts** — Bad PoKs, bad VSS shares, and invalid partial signature shares throw `FrostBlameError(culpritId, code, message)`.
- **Nano State Block Helpers** — `prepareNanoStateBlock()`, `finalizeNanoStateBlock()`, and `verifySignedNanoStateBlock()`.
- **Encrypted Peer Envelopes + Blind Relay** — `X25519 + HKDF-SHA256 + AES-256-GCM` envelopes bound to ceremony ID and direction, plus a loopback-hardened, rate-limited WebSocket relay.

## Quick Start

```bash
npm install
npm run build
npm test
```

### Run the CLI Demo

```bash
node dist/cli.js dkg-demo --threshold 2 --participants 3
node dist/cli.js dealer --threshold 2 --participants 3
node dist/cli.js relay --port 8787
```

### Library Usage (2-of-3 Signing a Nano State Block)

```ts
import {
  dkgRound1,
  dkgRound2,
  dkgFinalize,
  signRound1,
  signRound2,
  aggregateSignatures,
  prepareNanoStateBlock,
  finalizeNanoStateBlock,
} from "nano-frost";

// 1. Run 2-round Pedersen DKG among participants 1, 2, 3 (threshold 2).
const r1 = [1, 2, 3].map((id) => dkgRound1({ id, threshold: 2, maxSigners: 3 }));
const r1Pkgs = r1.map((x) => x.round1Package);
const r2 = r1.map((x) =>
  dkgRound2(x.secretPackage, r1Pkgs.filter((p) => p.id !== x.round1Package.id))
);
const keys = r2.map((x, idx) => {
  const id = idx + 1;
  return dkgFinalize(
    x.secretPackage,
    r1Pkgs.filter((p) => p.id !== id),
    r2.filter((_, j) => j !== idx).map((peer) => peer.outboundShares[String(id)])
  );
});

const pub = keys[0].publicKeyPackage;

// 2. Prepare a standard Nano state block for the shared group address.
const prepared = prepareNanoStateBlock({
  account: pub.groupAddress,
  previous: "0".repeat(64),
  representative: pub.groupAddress,
  balance: "1000000000000000000000000000000",
  link: "0".repeat(64),
});

// 3. Any 2 of 3 signers (here participants 1 and 3) run 2-round signing.
const signers = [keys[0].keyPackage, keys[2].keyPackage];
const round1 = signers.map((kp) => signRound1(kp));
const commitments = round1.map((r) => r.commitments);
const shares = signers.map((kp, i) =>
  signRound2({ keyPackage: kp, nonces: round1[i].nonces, commitments, message: prepared.message })
);

// 4. Aggregate and attach standard Nano signature.
const frostSig = aggregateSignatures({
  publicKeyPackage: pub,
  commitments,
  signatureShares: shares,
  message: prepared.message,
});
const signedBlock = finalizeNanoStateBlock(prepared, frostSig);
// signedBlock is ready for Nano node RPC `process`!
```

## Specification

See [SPEC.md](./SPEC.md) for the full `FROST-ED25519-BLAKE2B-NANO-v1` specification.

## License

MIT © 2026 TruckerMatt
