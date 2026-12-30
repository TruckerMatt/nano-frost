# nano-frost

**FROST $t$-of-$n$ Threshold Signatures (RFC 9591) over Ed25519-BLAKE2b-512 for Nano (XNO).**

Enable 2-of-3 escrow, DAO/team multisig treasuries, and social recovery wallets on Nano **with zero L1 protocol changes**. Aggregated signatures are standard 64-byte `(R || z)` Nano Ed25519-BLAKE2b-512 signatures verified directly by Nano nodes and `nanocurrency-web`.

> [!WARNING]
> **Security Disclaimer:** This implementation has undergone automated code and cryptographic review passes, but has **not** received a formal third-party cryptographic audit. Do not use it to custody high-value mainnet funds without an independent audit.

## Features

- **Standard Nano L1 Compatibility** — `H2` uses raw `BLAKE2b-512(R || Y || hash) mod L` with no domain prefix so `tools.verifyBlock()` and Nano nodes accept every signature natively.
- **2-Round Pedersen DKG with Mandatory Confirmation** — No single party ever knows the full private key. Includes Schnorr proofs of knowledge, Feldman VSS verification with identifiable aborts (`FrostBlameError`), and a transcript confirmation that every participant must sign before the library releases an address. The DKG comes from the original FROST paper ([Komlo and Goldberg](https://eprint.iacr.org/2020/852)); RFC 9591 covers signing only.
- **Block-Aware Signing** — `signNanoBlockRound2()` rebuilds the hash from the block fields, derives the amount from the hash-verified previous block, and signs only what the signer approved.
- **Verifiable Trusted Dealer** — Optional Shamir secret sharing for an existing Nano private key or quick prototyping. The dealer publishes coefficient commitments and participants check their shares against them.
- **Burn-Before-Validate Nonces** — `FrostSigningNonces` uses private fields, `toJSON()` redaction, and permanently destroys nonces on `consume()` *before* validating inputs to prevent nonce-reuse key extraction.
- **Identifiable Aborts** — Bad PoKs, bad VSS shares, and invalid partial signature shares throw `FrostBlameError(culpritId, code, message)`.
- **Nano State Block Helpers** — `prepareNanoStateBlock()`, `summarizeNanoStateBlock()`, `finalizeNanoStateBlock()`, and `verifySignedNanoStateBlock()`.
- **Signed Broadcasts, Encrypted Peer Envelopes, Blind Relay** — Ed25519 identity signatures, per-ceremony `X25519 + HKDF-SHA256 + AES-256-GCM` envelopes bound to ceremony ID and direction, plus a loopback-hardened, rate-limited WebSocket relay.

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

# Reachable from other machines: a token of at least 16 characters is mandatory.
NANO_FROST_AUTH_TOKEN=<long random token> node dist/cli.js relay --host 0.0.0.0 --allow-non-loopback
```

An empty `NANO_FROST_AUTH_TOKEN` counts as unset: a loopback relay then starts **without** authentication and prints a warning. If you publish a loopback relay through a reverse proxy, make sure the token is really set, otherwise anyone who can reach the proxy can connect.

The relay speaks plain `ws://`, so put it behind a TLS proxy when it is reachable from other machines. Rooms hold 16 participants by default; use `--max-room-participants` and `--max-connections-per-ip` for larger groups (up to 255). Behind a proxy all clients share one address, so size the per-IP limit for all rooms together. The token controls who may connect, not who they claim to be: anyone holding it can occupy a free participant ID or send broadcasts, which is why broadcasts must be signed.

### Library Usage (2-of-3 Signing a Nano State Block)

All participants run in one process here to keep the example short. In a real ceremony each one runs on its own device.

```ts
import {
  aggregateSignatures,
  confirmGroupKey,
  createDkgRound1Message,
  createKeyConfirmation,
  dkgFinalize,
  dkgRound1,
  dkgRound2,
  exportPendingKey,
  finalizeNanoStateBlock,
  generateCeremonyId,
  generateIdentityKeypair,
  generatePeerEncryptionKeypair,
  openDkgRound1Message,
  signNanoBlockRound2,
  signRound1,
} from "nano-frost";

const ids = [1, 2, 3];

// 0. Long-term identity keys. Exchange the public halves in person or over another trusted channel.
const identities = ids.map(() => generateIdentityKeypair());
const identityPublicKeys = Object.fromEntries(ids.map((id, i) => [id, identities[i].publicKey]));

// 1. Round 1: a fresh ceremony ID and a fresh encryption key per ceremony, broadcast signed.
const ceremonyId = generateCeremonyId();
const r1 = ids.map((id) => dkgRound1({ id, threshold: 2, maxSigners: 3, ceremonyId }));
const encryption = ids.map(() => generatePeerEncryptionKeypair());
const broadcasts = r1.map((x, i) =>
  createDkgRound1Message({
    ceremonyId,
    round1Package: x.round1Package,
    encryptionPublicKey: encryption[i].publicKey,
    identityPrivateKey: identities[i].privateKey,
  })
);
const opened = broadcasts.map((message, i) =>
  openDkgRound1Message({
    message,
    expectedCeremonyId: ceremonyId,
    expectedFrom: ids[i],
    identityPublicKey: identityPublicKeys[ids[i]],
  })
);
const peersOf = (id: number) => opened.map((o) => o.round1Package).filter((p) => p.id !== id);

// 2. Round 2: send each outbound share with encryptPeerMessage() to the peer's encryptionPublicKey,
//    and open it with decryptPeerMessage(). (Passed directly here.)
const r2 = r1.map((x) => dkgRound2(x.secretPackage, peersOf(x.round1Package.id)));
const pending = r2.map((x, i) =>
  dkgFinalize(
    x.secretPackage,
    peersOf(ids[i]),
    r2.filter((_, j) => j !== i).map((peer) => peer.outboundShares[ids[i]])
  )
);

// 3. Each participant writes its unconfirmed share to encrypted, durable storage BEFORE confirming.
//    After a crash, importPendingKey() resumes from here.
const saved = pending.map((p) => JSON.stringify(exportPendingKey(p)));

// 4. Confirmation: the address stays hidden until every participant has signed the same transcript.
const confirmations = pending.map((p, i) =>
  createKeyConfirmation({ pending: p, identityPrivateKey: identities[i].privateKey })
);
const keys = pending.map((p) => confirmGroupKey({ pending: p, confirmations, identityPublicKeys }));
const pub = keys[0].publicKeyPackage;
//    Now store exportKeyPackage(keys[i].keyPackage) and the public key package, forward
//    keys[i].confirmations plus your own to everyone, and fund the address only after ALL participants report
//    that they finished and stored their share.

// 5. Open the account by receiving 1 XNO. Each signer states what it expects the block to do.
const sourceBlockHash = "AB".repeat(32); // hash of the send block paying pub.groupAddress
const block = {
  account: pub.groupAddress,
  previous: "0".repeat(64),
  representative: pub.groupAddress,
  balance: "1000000000000000000000000000000",
  link: sourceBlockHash,
};
const expected = {
  kind: "open",
  amountRaw: "1000000000000000000000000000000",
  sourceBlockHash,
  representative: pub.groupAddress,
} as const;

// Any 2 of 3 signers. For every later block also pass previousBlock, the account's frontier block.
const signers = [keys[0].keyPackage, keys[2].keyPackage];
const round1 = signers.map((kp) => signRound1(kp));
const commitments = round1.map((r) => r.commitments);
const results = signers.map((keyPackage, i) =>
  signNanoBlockRound2({ keyPackage, nonces: round1[i].nonces, commitments, block, expected })
);

// 6. Aggregate and attach a standard Nano signature.
const signature = aggregateSignatures({
  publicKeyPackage: pub,
  commitments,
  signatureShares: results.map((r) => r.signatureShare),
  message: results[0].prepared.message,
});
const signedBlock = finalizeNanoStateBlock(results[0].prepared, signature);
// signedBlock is ready for Nano node RPC `process`!
```

### If Confirmation Fails

Sending your confirmation is the point of no return. From then on others may release the address and fund it without hearing from you again. **After sending it, never delete your share just because you see an error.**

- **`MISSING_CONFIRMATION`:** wait, or ask any participant to forward the confirmations it has, including its own (the list `confirmGroupKey` returns contains only the other participants' confirmations). They are signed, so forwarded copies are as good as originals. Invalid messages are ignored.
- **`TRANSCRIPT_MISMATCH`:** somebody signed a different transcript. Do not fund the address, and tell everyone not to. Your share is kept. The named participant may have sent a matching confirmation to others, who may already have the address. Collect every confirmation the others received and call `confirmGroupKey()` again: one matching confirmation per participant is enough, even next to a conflicting one.
- **When may you delete the share (`zeroize()` and the stored export)?** If you never sent your confirmation, at any time. If you did send it, only if a participant you trust tells you directly that it signed a different digest and never yours, because then nobody can complete your version. A conflicting message from the suspect alone proves nothing. When in doubt, keep the share.
- Restart with a new ceremony ID and new Round 1 packages. Never run or confirm the same ceremony twice.

Do not call `signRound2()` on a hash that somebody sent you. It cannot tell a small payment from one that empties the account.

### Splitting an existing Nano key

```ts
const dealer = trustedDealerKeygen({
  threshold: 2,
  maxSigners: 3,
  existingPrivateKey, // the 32-byte private key exported by your wallet, not the seed
  expectedAddress, // the address it controls; required, and checked
});
```

Send each participant its own `exportKeyPackage(...)` output privately, plus `dealer.publicKeyPackage`. Each participant calls `receiveDealerShare()`, then follows steps 3 and 4 above. The dealer knows the address from the start, so it must keep its copies of the shares, and not fund a new address, until `verifyKeyConfirmations()` with `computeDealerDigest()` accepts a confirmation from every participant.

**The original key still works.** Anyone who has the old private key or its seed can still spend alone. Splitting it adds a second way to spend and removes nothing. For real shared custody, run the DKG and move the funds to the new address.

## Limits

- **Backups:** each participant must back up its own exported key package and the public key package. If fewer than `threshold` shares survive, the funds are lost.
- **Reusing encryption keys** removes forward secrecy: a leaked long-lived X25519 key would expose every recorded share sent to it. Generate one per ceremony and discard it afterwards.
- **Timing and memory:** scalar arithmetic uses JavaScript `bigint`, which is not constant-time, and the runtime may keep copies of secrets that `zeroize()` cannot reach. Do not run signers on a machine shared with untrusted code.
- **Any participant can block a DKG** by staying silent or by sending conflicting confirmations. Funds are at risk only if someone funds the address before everyone has finished and stored a share, or if a member deletes a share after confirming. See "If Confirmation Fails".
- **The address is not secret:** anyone who sees the Round 1 packages or the dealer's public key package can compute it early. Ignore an address announced by someone else until your own `confirmGroupKey()` returns it.
- **Legacy blocks:** `signNanoBlockRound2()` refuses accounts whose frontier is a pre-state (legacy) block.

## Upgrading from 0.1.0

- `dkgRound1()` requires `ceremonyId`. Later rounds take it from the Round 1 secret package.
- `dkgFinalize()` returns a `PendingGroupKey`. Store `exportPendingKey()`, exchange `createKeyConfirmation()` messages, and call `confirmGroupKey()` to get the key packages and address.
- `importKeyPackage()` requires the public key package.
- `trustedDealerKeygen()` requires `expectedAddress` with `existingSecretScalar`. Use `existingPrivateKey` for a wallet's private key.
- `createCeremonyRelay({ allowNonLoopback: true })` requires an `authToken` of at least 16 characters.
- Signatures, addresses, the ciphersuite, and peer envelopes are unchanged. Key packages stored by 0.1.0 still import. If a 0.1.0 DKG involved anyone you do not fully trust, test that every quorum can sign before relying on that address.

## Specification

See [SPEC.md](./SPEC.md) for the full `FROST-ED25519-BLAKE2B-NANO-v1` specification.

## License

MIT © 2026 TruckerMatt
