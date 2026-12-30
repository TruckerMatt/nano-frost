// Public key package verification and the mandatory group-key confirmation step.

import { assertValidCeremonyId, lengthPrefixedParts } from "./encoding.js";
import { nanoAddressToPublicKey, publicKeyToNanoAddress } from "./blake2b.js";
import { assertIdentityPublicKey, signCeremonyMessage, verifyCeremonyMessage } from "./identity.js";
import {
  IDENTITY,
  assertValidParticipantId,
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
  scalarMulBase,
  scalarToLeBytes,
  type EdPoint,
} from "./math.js";
import {
  CIPHERSUITE,
  FrostError,
  SecretShareValue,
  type DkgRound1Package,
  type ExportedPendingKey,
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

interface HeldKey {
  readonly keyPackage: KeyPackage;
  readonly publicKeyPackage: PublicKeyPackage;
  exported: boolean;
}

const pendingKeys = new WeakMap<PendingGroupKey, HeldKey>();

function heldKey(pending: PendingGroupKey): HeldKey {
  const held = pendingKeys.get(pending);
  if (!held) throw new FrostError("PENDING_KEY_CLOSED", "This pending key was destroyed");
  return held;
}

/**
 * A generated key that is NOT yet safe to fund. It deliberately carries no address: a participant can
 * pass every local check and still hold shares that never combine with the others' shares.
 *
 * 1. exportPendingKey() and store the result durably. Your confirmation lets others release and fund
 *    the address, so your share must survive a crash from that moment on.
 * 2. createKeyConfirmation() and send it to every participant.
 * 3. confirmGroupKey() with everyone else's confirmations to obtain the key packages and address.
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
    publicKeyPackage: PublicKeyPackage,
    /** True when restored from an export. */
    exported = false
  ) {
    this.ceremonyId = ceremonyId;
    this.id = keyPackage.id;
    this.threshold = keyPackage.threshold;
    this.maxSigners = keyPackage.maxSigners;
    this.transcriptDigest = transcriptDigest;
    pendingKeys.set(this, { keyPackage, publicKeyPackage, exported });
    Object.freeze(this);
  }

  /**
   * Destroys this in-memory copy of the secret share. Key packages already returned by
   * confirmGroupKey() keep their own copy.
   *
   * DANGER: once your confirmation has been sent, other participants may already have released and
   * funded the address, even if you see a mismatch or missing confirmations. Destroying the last copy
   * of your share can then lock the funds or leave them to the others.
   */
  zeroize(): void {
    pendingKeys.get(this)?.keyPackage.signingShare.zeroize();
    pendingKeys.delete(this);
  }
}

const PENDING_FORMAT = "nano-frost-pending-key";
const PENDING_STATUS = "UNCONFIRMED-DO-NOT-FUND";

function pendingChecksum(d: Omit<ExportedPendingKey, "checksum">): string {
  return bytesToHex(
    blake2b(
      lengthPrefixedParts(
        `${CIPHERSUITE}:pending-key:v1`,
        d.ceremonyId,
        d.transcriptDigest,
        d.id,
        d.threshold,
        d.maxSigners,
        d.signingShareHex,
        ...d.vssCommitment
      ),
      32
    ),
    false
  );
}

/**
 * Exports an unconfirmed key INCLUDING ITS SECRET SHARE, so that the ceremony can be resumed after a
 * crash. Write it to encrypted, durable storage before calling createKeyConfirmation(). Keep it until
 * the confirmed key package has been stored. Calling this function does not store anything by itself.
 */
export function exportPendingKey(pending: PendingGroupKey): ExportedPendingKey {
  const held = heldKey(pending);
  const { vssCommitment } = held.publicKeyPackage;
  if (!vssCommitment) {
    throw new FrostError("MISSING_VSS_COMMITMENT", "Pending key has no coefficient commitments");
  }
  const data = {
    format: PENDING_FORMAT,
    v: 1,
    status: PENDING_STATUS,
    ceremonyId: pending.ceremonyId,
    transcriptDigest: pending.transcriptDigest,
    id: pending.id,
    threshold: pending.threshold,
    maxSigners: pending.maxSigners,
    signingShareHex: held.keyPackage.signingShare.exportHex(),
    vssCommitment: [...vssCommitment],
  } as const;
  held.exported = true;
  return { ...data, checksum: pendingChecksum(data) };
}

/** Restores an exported pending key, checking its integrity and the share against the commitments. */
export function importPendingKey(data: ExportedPendingKey): PendingGroupKey {
  const bad = (msg: string) => new FrostError("INVALID_PENDING_KEY", msg);
  if (!data || typeof data !== "object" || data.format !== PENDING_FORMAT || data.v !== 1) {
    throw bad("Not a supported pending key export");
  }
  const { ceremonyId, transcriptDigest, id, threshold, maxSigners, signingShareHex, vssCommitment } = data;
  assertValidCeremonyId(ceremonyId);
  assertValidThresholdParams(threshold, maxSigners);
  assertValidParticipantId(id);
  if (id > maxSigners) throw bad("Participant ID exceeds maxSigners");
  if (typeof transcriptDigest !== "string" || !/^[0-9a-f]{64}$/.test(transcriptDigest)) {
    throw bad("Malformed transcript digest");
  }
  if (
    typeof signingShareHex !== "string" ||
    !Array.isArray(vssCommitment) ||
    vssCommitment.length !== threshold ||
    !vssCommitment.every((c) => typeof c === "string")
  ) {
    throw bad("Malformed share or commitments");
  }
  if (data.checksum !== pendingChecksum(data)) {
    throw bad("Checksum mismatch: the stored pending key is damaged");
  }

  const commitments = vssCommitment.map((c) => decodePointStrict(c));
  const verifyingShares: Record<string, string> = {};
  for (let m = 1; m <= maxSigners; m++) {
    verifyingShares[String(m)] = encodePointHex(evalCommitmentPolynomial(commitments, BigInt(m)));
  }
  const groupPublicKey = encodePointHex(commitments[0]);
  const groupAddress = publicKeyToNanoAddress(encodePoint(commitments[0]));
  const share = hexToScalar(signingShareHex);
  const verifyingShare = verifyingShares[String(id)];
  if (share === 0n || encodePointHex(scalarMulBase(share)) !== verifyingShare) {
    throw bad("Secret share does not match the commitments");
  }
  const shareBytes = scalarToLeBytes(share);
  const signingShare = new SecretShareValue(shareBytes);
  shareBytes.fill(0);
  const common = { ciphersuite: CIPHERSUITE, threshold, maxSigners, groupPublicKey, groupAddress };
  return new PendingGroupKey(
    ceremonyId,
    transcriptDigest,
    { ...common, id, signingShare, verifyingShare },
    { ...common, verifyingShares, vssCommitment: commitments.map(encodePointHex) },
    true
  );
}

/**
 * Signs this participant's transcript digest for broadcast to every other participant.
 *
 * Sending it is the point of no return: the others may release and fund the address without hearing
 * from you again. It is therefore refused until exportPendingKey() has been called, and the export
 * must actually be in durable storage before the confirmation is sent.
 */
export function createKeyConfirmation(params: {
  pending: PendingGroupKey;
  identityPrivateKey: string;
  /** Opt-out for tests and demos: a crash after sending can lose the share and lock the funds. */
  dangerouslyAllowUnsavedShare?: boolean;
}): SignedCeremonyMessage {
  const { pending, identityPrivateKey, dangerouslyAllowUnsavedShare } = params;
  if (!heldKey(pending).exported && dangerouslyAllowUnsavedShare !== true) {
    throw new FrostError(
      "PENDING_KEY_NOT_EXPORTED",
      "Store the result of exportPendingKey() before confirming: others may fund the address right after"
    );
  }
  return signCeremonyMessage({
    ceremonyId: pending.ceremonyId,
    from: pending.id,
    kind: KIND_KEY_CONFIRMATION,
    payload: pending.transcriptDigest,
    identityPrivateKey,
  });
}

/**
 * Checks that every participant (except `ownId`, if given) signed `transcriptDigest`, and returns one
 * matching confirmation per participant. All candidates are considered: invalid messages are ignored,
 * and a conflicting confirmation does not outweigh a matching one from the same participant.
 *
 * confirmGroupKey() does this for participants. A trusted dealer calls it with computeDealerDigest()
 * before funding the address or deleting its copies of the shares.
 */
export function verifyKeyConfirmations(params: {
  ceremonyId: string;
  transcriptDigest: string;
  maxSigners: number;
  ownId?: ParticipantId;
  confirmations: readonly SignedCeremonyMessage[];
  /** Pinned identity public key of every checked participant, keyed by participant ID. */
  identityPublicKeys: Readonly<Record<string, string>>;
}): SignedCeremonyMessage[] {
  const { ceremonyId, transcriptDigest, maxSigners, ownId, confirmations, identityPublicKeys } = params;
  assertValidCeremonyId(ceremonyId);
  assertValidThresholdParams(2, maxSigners);

  const pinned = new Set<string>();
  const matching: SignedCeremonyMessage[] = [];
  const missing: number[] = [];
  const mismatched: number[] = [];
  let ignored = 0;
  for (let peer = 1; peer <= maxSigners; peer++) {
    if (peer === ownId) continue;
    const identityPublicKey = Object.hasOwn(identityPublicKeys, String(peer))
      ? identityPublicKeys[String(peer)]
      : undefined;
    if (!identityPublicKey) {
      throw new FrostError("MISSING_IDENTITY_KEY", `No pinned identity key for participant ${peer}`);
    }
    if (pinned.has(identityPublicKey)) {
      throw new FrostError("DUPLICATE_IDENTITY_KEY", "Two participants share one pinned identity key");
    }
    assertIdentityPublicKey(identityPublicKey);
    pinned.add(identityPublicKey);

    let match: SignedCeremonyMessage | undefined;
    let conflicting = false;
    for (const message of confirmations) {
      if (message?.from !== peer) continue;
      let digest: string;
      try {
        digest = verifyCeremonyMessage({
          message,
          expectedCeremonyId: ceremonyId,
          expectedFrom: peer,
          expectedKind: KIND_KEY_CONFIRMATION,
          identityPublicKey,
        });
      } catch (err) {
        if (!(err instanceof FrostError)) throw err;
        ignored++;
        continue;
      }
      if (digest === transcriptDigest) {
        match = message;
        break;
      }
      conflicting = true;
    }
    if (match) matching.push(match);
    else if (conflicting) mismatched.push(peer);
    else missing.push(peer);
  }

  if (mismatched.length > 0) {
    throw new FrostError(
      "TRANSCRIPT_MISMATCH",
      `Participants ${mismatched.join(", ")} confirmed a different transcript. Do not fund this key, but ` +
        "keep your share: if you already sent your confirmation, others may have released the address. " +
        "Ask every participant for all confirmations they received and try again"
    );
  }
  if (missing.length > 0) {
    throw new FrostError(
      "MISSING_CONFIRMATION",
      `Still waiting for valid key confirmations from participants ${missing.join(", ")}` +
        (ignored > 0 ? ` (${ignored} invalid messages ignored)` : "")
    );
  }
  return matching;
}

/**
 * Releases the key packages and address once EVERY other participant has signed the same transcript
 * digest. On any failure the pending key and its share are kept, so the call can be repeated with more
 * confirmations. Only PendingGroupKey.zeroize() destroys the share.
 *
 * Store the returned key packages, forward the returned `confirmations` to every other participant,
 * and fund the address only after each of them reports that it finished too.
 */
export function confirmGroupKey(params: {
  pending: PendingGroupKey;
  /** Everything received so far, in any order. Forwarded copies are as good as originals. */
  confirmations: readonly SignedCeremonyMessage[];
  /** Pinned identity public key of every other participant, keyed by participant ID. */
  identityPublicKeys: Readonly<Record<string, string>>;
}): {
  keyPackage: KeyPackage;
  publicKeyPackage: PublicKeyPackage;
  /** One matching confirmation per other participant. Forward these TOGETHER WITH YOUR OWN confirmation, which is not in this list, so that anyone who is stuck can finish as well. */
  confirmations: SignedCeremonyMessage[];
} {
  const { pending, identityPublicKeys } = params;
  const held = heldKey(pending);
  const confirmations = verifyKeyConfirmations({
    ceremonyId: pending.ceremonyId,
    transcriptDigest: pending.transcriptDigest,
    maxSigners: pending.maxSigners,
    ownId: pending.id,
    confirmations: params.confirmations,
    identityPublicKeys,
  });
  const shareBytes = held.keyPackage.signingShare.toBytes();
  const signingShare = new SecretShareValue(shareBytes);
  shareBytes.fill(0);
  return {
    keyPackage: { ...held.keyPackage, signingShare },
    publicKeyPackage: held.publicKeyPackage,
    confirmations,
  };
}
