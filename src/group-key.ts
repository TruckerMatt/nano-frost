// Public key package verification and the mandatory group-key confirmation step.

import { assertValidCeremonyId, lengthPrefixedParts } from "./encoding.js";
import { nanoAddressToPublicKey, publicKeyToNanoAddress } from "./blake2b.js";
import { signCeremonyMessage, verifyCeremonyMessage } from "./identity.js";
import {
  IDENTITY,
  assertValidThresholdParams,
  blake2b,
  bytesToHex,
  decodePointStrict,
  encodePoint,
  encodePointHex,
  hexToScalar,
  modInverse,
  modL,
  scalarMul,
  scalarToLeBytes,
  type EdPoint,
} from "./math.js";
import {
  CIPHERSUITE,
  FrostError,
  type DkgRound1Package,
  type KeyPackage,
  type ParticipantId,
  type PublicKeyPackage,
  type SignedCeremonyMessage,
} from "./types.js";

const KIND_KEY_CONFIRMATION = "key-confirmation";

function uint32BE(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n, 0);
  return b;
}

/** Evaluates commitment polynomial sum_{k=0}^{t-1} [x^k] C_k. */
export function evalCommitmentPolynomial(commitments: readonly EdPoint[], x: bigint): EdPoint {
  let acc = IDENTITY;
  let xPow = 1n;
  for (const c of commitments) {
    acc = acc.add(scalarMul(c, xPow));
    xPow = modL(xPow * x);
  }
  return acc;
}

/**
 * Digest of everything that must be identical for all DKG participants: ceremony ID, t, n, and every
 * Round 1 package (all VSS commitments, not only C_{j,0}) in ascending participant order.
 */
export function computeDkgTranscriptDigest(params: {
  ceremonyId: string;
  threshold: number;
  maxSigners: number;
  /** Round 1 packages of all n participants, including one's own. */
  round1Packages: readonly DkgRound1Package[];
}): string {
  const { ceremonyId, threshold, maxSigners, round1Packages } = params;
  assertValidCeremonyId(ceremonyId);
  assertValidThresholdParams(threshold, maxSigners);
  const sorted = [...round1Packages].sort((a, b) => a.id - b.id);
  if (sorted.length !== maxSigners || sorted.some((p, i) => p.id !== i + 1)) {
    throw new FrostError("INVALID_TRANSCRIPT", `Transcript needs exactly one package for each of 1..${maxSigners}`);
  }
  const chunks: Uint8Array[] = [
    lengthPrefixedParts(`${CIPHERSUITE}:dkg-transcript:v1`, ceremonyId),
    uint32BE(threshold),
    uint32BE(maxSigners),
  ];
  for (const pkg of sorted) {
    if (pkg.commitments.length !== threshold) {
      throw new FrostError("INVALID_TRANSCRIPT", `Participant ${pkg.id} has the wrong commitment count`);
    }
    chunks.push(
      uint32BE(pkg.id),
      ...pkg.commitments.map((c) => encodePoint(decodePointStrict(c))),
      encodePoint(decodePointStrict(pkg.proofOfKnowledge.R)),
      scalarToLeBytes(hexToScalar(pkg.proofOfKnowledge.z))
    );
  }
  return bytesToHex(blake2b(Buffer.concat(chunks), 32), false);
}

/** Digest of a trusted dealer's coefficient commitments, compared by participants like a transcript. */
export function computeDealerDigest(ceremonyId: string, publicKeyPackage: PublicKeyPackage): string {
  assertValidCeremonyId(ceremonyId);
  const { threshold, maxSigners, vssCommitment } = verifyPublicKeyPackage(publicKeyPackage);
  if (!vssCommitment) {
    throw new FrostError("MISSING_VSS_COMMITMENT", "Dealer did not publish its coefficient commitments");
  }
  return bytesToHex(
    blake2b(
      Buffer.concat([
        lengthPrefixedParts(`${CIPHERSUITE}:dealer-commitment:v1`, ceremonyId),
        uint32BE(threshold),
        uint32BE(maxSigners),
        ...vssCommitment.map((c) => encodePoint(decodePointStrict(c))),
      ]),
      32
    ),
    false
  );
}

/** Lagrange basis polynomial for `id` over 1..t evaluated at x. */
function lagrangeAt(id: number, t: number, x: number): bigint {
  let num = 1n;
  let den = 1n;
  for (let j = 1; j <= t; j++) {
    if (j === id) continue;
    num = modL(num * BigInt(x - j));
    den = modL(den * BigInt(id - j));
  }
  return modL(num * modInverse(den));
}

/**
 * Checks that a PublicKeyPackage is internally consistent: the group key and all n verifying shares
 * lie on one degree t-1 polynomial (the published VSS commitment when present), and the address
 * matches. Returns a normalized copy. Consistency alone does not prove others hold the same package.
 */
export function verifyPublicKeyPackage(pkg: PublicKeyPackage): PublicKeyPackage {
  if (!pkg || typeof pkg !== "object" || pkg.ciphersuite !== CIPHERSUITE) {
    throw new FrostError("UNSUPPORTED_CIPHERSUITE", `Unsupported ciphersuite: ${pkg?.ciphersuite}`);
  }
  const { threshold, maxSigners } = pkg;
  assertValidThresholdParams(threshold, maxSigners);
  const bad = (msg: string) => new FrostError("INVALID_PUBLIC_KEY_PACKAGE", msg);

  const Y = decodePointStrict(pkg.groupPublicKey);
  const addressKey = typeof pkg.groupAddress === "string" ? nanoAddressToPublicKey(pkg.groupAddress) : null;
  if (!addressKey || bytesToHex(addressKey, false) !== encodePointHex(Y)) {
    throw bad("groupAddress does not match groupPublicKey");
  }
  const raw = pkg.verifyingShares;
  if (!raw || typeof raw !== "object" || Object.keys(raw).length !== maxSigners) {
    throw bad(`Expected exactly ${maxSigners} verifying shares`);
  }
  const shares: EdPoint[] = [];
  for (let m = 1; m <= maxSigners; m++) {
    if (!Object.hasOwn(raw, String(m))) throw bad(`Missing verifying share for participant ${m}`);
    shares.push(decodePointStrict(raw[String(m)]));
  }

  let vss: EdPoint[] | undefined;
  if (pkg.vssCommitment !== undefined) {
    if (!Array.isArray(pkg.vssCommitment) || pkg.vssCommitment.length !== threshold) {
      throw bad(`Expected ${threshold} VSS commitments`);
    }
    vss = pkg.vssCommitment.map((c) => decodePointStrict(c));
  }
  const evalAt = (x: number): EdPoint => {
    if (vss) return evalCommitmentPolynomial(vss, BigInt(x));
    let acc = IDENTITY;
    for (let i = 1; i <= threshold; i++) acc = acc.add(scalarMul(shares[i - 1], lagrangeAt(i, threshold, x)));
    return acc;
  };
  if (!evalAt(0).equals(Y)) throw bad("Group public key does not match the shares");
  for (let m = 1; m <= maxSigners; m++) {
    if (!evalAt(m).equals(shares[m - 1])) {
      throw bad(`Verifying share for participant ${m} is not on the group polynomial`);
    }
  }

  return {
    ciphersuite: CIPHERSUITE,
    threshold,
    maxSigners,
    verifyingShares: Object.fromEntries(shares.map((p, i) => [String(i + 1), encodePointHex(p)])),
    groupPublicKey: encodePointHex(Y),
    groupAddress: publicKeyToNanoAddress(encodePoint(Y)),
    ...(vss ? { vssCommitment: vss.map(encodePointHex) } : {}),
  };
}

const pendingKeys = new WeakMap<
  PendingGroupKey,
  { keyPackage: KeyPackage; publicKeyPackage: PublicKeyPackage }
>();

/**
 * A generated key that is NOT yet safe to fund. It deliberately carries no address: a participant can
 * pass every local check and still hold shares that never combine with the others' shares. Exchange
 * confirmations and call confirmGroupKey() to obtain the key packages and address.
 */
export class PendingGroupKey {
  readonly ceremonyId: string;
  readonly id: ParticipantId;
  readonly threshold: number;
  readonly maxSigners: number;
  /** Must be identical for every participant. */
  readonly transcriptDigest: string;

  constructor(
    ceremonyId: string,
    transcriptDigest: string,
    keyPackage: KeyPackage,
    publicKeyPackage: PublicKeyPackage
  ) {
    this.ceremonyId = ceremonyId;
    this.id = keyPackage.id;
    this.threshold = keyPackage.threshold;
    this.maxSigners = keyPackage.maxSigners;
    this.transcriptDigest = transcriptDigest;
    pendingKeys.set(this, { keyPackage, publicKeyPackage });
    Object.freeze(this);
  }

  /** Destroys the unconfirmed secret share. */
  zeroize(): void {
    pendingKeys.get(this)?.keyPackage.signingShare.zeroize();
    pendingKeys.delete(this);
  }
}

/** Signs this participant's transcript digest for broadcast to every other participant. */
export function createKeyConfirmation(params: {
  pending: PendingGroupKey;
  identityPrivateKey: string;
}): SignedCeremonyMessage {
  const { pending, identityPrivateKey } = params;
  return signCeremonyMessage({
    ceremonyId: pending.ceremonyId,
    from: pending.id,
    kind: KIND_KEY_CONFIRMATION,
    payload: pending.transcriptDigest,
    identityPrivateKey,
  });
}

/**
 * Releases the key packages and address once EVERY other participant has signed the same transcript
 * digest. A missing or badly signed confirmation throws and can be retried. A validly signed but
 * different digest means participants saw different data: the share is destroyed and the ceremony
 * must be restarted with a new ceremony ID.
 */
export function confirmGroupKey(params: {
  pending: PendingGroupKey;
  confirmations: readonly SignedCeremonyMessage[];
  /** Pinned identity public key of every other participant, keyed by participant ID. */
  identityPublicKeys: Readonly<Record<string, string>>;
}): { keyPackage: KeyPackage; publicKeyPackage: PublicKeyPackage } {
  const { pending, confirmations, identityPublicKeys } = params;
  const held = pendingKeys.get(pending);
  if (!held) {
    throw new FrostError("PENDING_KEY_CLOSED", "This pending key was already confirmed or destroyed");
  }

  const pinned = new Set<string>();
  const missing: number[] = [];
  const mismatched: number[] = [];
  for (let peer = 1; peer <= pending.maxSigners; peer++) {
    if (peer === pending.id) continue;
    const identityPublicKey = Object.hasOwn(identityPublicKeys, String(peer))
      ? identityPublicKeys[String(peer)]
      : undefined;
    if (!identityPublicKey) {
      throw new FrostError("MISSING_IDENTITY_KEY", `No pinned identity key for participant ${peer}`);
    }
    if (pinned.has(identityPublicKey)) {
      throw new FrostError("DUPLICATE_IDENTITY_KEY", "Two participants share one pinned identity key");
    }
    pinned.add(identityPublicKey);

    const message = confirmations.find((c) => c?.from === peer);
    if (!message) {
      missing.push(peer);
      continue;
    }
    const digest = verifyCeremonyMessage({
      message,
      expectedCeremonyId: pending.ceremonyId,
      expectedFrom: peer,
      expectedKind: KIND_KEY_CONFIRMATION,
      identityPublicKey,
    });
    if (digest !== pending.transcriptDigest) mismatched.push(peer);
  }

  if (mismatched.length > 0) {
    pending.zeroize();
    throw new FrostError(
      "TRANSCRIPT_MISMATCH",
      `Participants ${mismatched.join(", ")} hold a different transcript. Do not fund this key: restart with a new ceremony ID`
    );
  }
  if (missing.length > 0) {
    throw new FrostError(
      "MISSING_CONFIRMATION",
      `Still waiting for key confirmations from participants ${missing.join(", ")}`
    );
  }
  pendingKeys.delete(pending);
  return held;
}
