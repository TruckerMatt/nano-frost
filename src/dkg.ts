// Trusted dealer key generation and 2-round Pedersen DKG for Nano FROST.
// RFC 9591 leaves DKG out of scope; this is the DKG of the original FROST paper (Komlo-Goldberg,
// ia.cr/2020/852), which assumes all participants see the same Round 1 broadcasts. The group-key
// confirmation step in group-key.ts enforces that assumption.

import { blake2b, hexToBytes, nanoAddressToPublicKey, publicKeyToNanoAddress } from "./blake2b.js";
import { assertValidCeremonyId } from "./encoding.js";
import {
  PendingGroupKey,
  computeDealerDigest,
  computeDkgTranscriptDigest,
  evalCommitmentPolynomial,
  verifyPublicKeyPackage,
} from "./group-key.js";
import {
  assertValidParticipantId,
  assertValidThresholdParams,
  decodePointStrict,
  encodePoint,
  encodePointHex,
  evalPolynomial,
  hashDkgPok,
  hexToScalar,
  IDENTITY,
  leBytesToBigInt,
  leBytesToScalar,
  modL,
  randomScalar,
  scalarMul,
  scalarMulBase,
  scalarToHex,
  scalarToLeBytes,
  type EdPoint,
} from "./math.js";
import {
  CIPHERSUITE,
  FrostBlameError,
  FrostError,
  SecretShareValue,
  type DealerKeygenResult,
  type DkgRound1Package,
  type DkgRound1SecretPackage,
  type DkgRound2SecretPackage,
  type DkgRound2SharePackage,
  type ExportedKeyPackage,
  type KeyPackage,
  type ParticipantId,
  type PublicKeyPackage,
} from "./types.js";

/** Generates a random degree (t - 1) polynomial with optional fixed constant term a_0. */
function generatePolynomial(threshold: number, fixedConstant?: bigint): bigint[] {
  const coeffs: bigint[] = [];
  if (fixedConstant !== undefined) {
    const a0 = modL(fixedConstant);
    if (a0 === 0n) {
      throw new FrostError("ZERO_SECRET", "Group secret scalar must be non-zero");
    }
    coeffs.push(a0);
  } else {
    coeffs.push(randomScalar());
  }
  for (let k = 1; k < threshold; k++) {
    coeffs.push(randomScalar());
  }
  return coeffs;
}

/** Computes Feldman VSS commitments C_k = [a_k]B for k = 0..t-1. */
function commitPolynomial(coeffs: readonly bigint[]): EdPoint[] {
  return coeffs.map((a) => scalarMulBase(a));
}

/** Generates a Schnorr proof of knowledge of a_0 corresponding to C_0 = [a_0]B. */
function createProofOfKnowledge(
  id: ParticipantId,
  a0: bigint,
  C0: EdPoint,
  ceremonyId: string
): { R: string; z: string } {
  const k = randomScalar();
  const R = scalarMulBase(k);
  const c = hashDkgPok(id, encodePoint(C0), encodePoint(R), ceremonyId);
  const z = modL(k + modL(a0 * c));
  return {
    R: encodePointHex(R),
    z: scalarToHex(z),
  };
}

/** Verifies a participant's Schnorr PoK bound to its ID, commitment C_{j,0}, and ceremonyId. */
export function verifyDkgProofOfKnowledge(pkg: DkgRound1Package, ceremonyId: string): void {
  assertValidCeremonyId(ceremonyId);
  assertValidParticipantId(pkg.id);
  if (!pkg.commitments || pkg.commitments.length === 0) {
    throw new FrostBlameError(pkg.id, "INVALID_COMMITMENTS", "Missing VSS commitments");
  }
  let C0: EdPoint;
  let R: EdPoint;
  let z: bigint;
  try {
    C0 = decodePointStrict(pkg.commitments[0]);
    R = decodePointStrict(pkg.proofOfKnowledge.R);
    z = hexToScalar(pkg.proofOfKnowledge.z);
  } catch (err) {
    throw new FrostBlameError(
      pkg.id,
      "INVALID_POK",
      `Malformed proof of knowledge: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  const c = hashDkgPok(pkg.id, encodePoint(C0), encodePoint(R), ceremonyId);
  const lhs = scalarMulBase(z);
  const rhs = R.add(scalarMul(C0, c));
  if (!lhs.equals(rhs)) {
    throw new FrostBlameError(pkg.id, "INVALID_POK", "Schnorr proof of knowledge failed");
  }
}

/** Expands a 32-byte Nano private key to its signing scalar: clamp(BLAKE2b-512(key)[0..32]) mod L. */
function nanoPrivateKeyToScalar(privateKey: string | Uint8Array): bigint {
  let keyBytes: Uint8Array;
  if (typeof privateKey === "string") {
    if (!/^[0-9a-fA-F]{64}$/.test(privateKey)) {
      throw new FrostError("INVALID_PRIVATE_KEY", "existingPrivateKey must be a 64-character hex string");
    }
    keyBytes = hexToBytes(privateKey);
  } else {
    if (!(privateKey instanceof Uint8Array) || privateKey.length !== 32) {
      throw new FrostError("INVALID_PRIVATE_KEY", "existingPrivateKey must be exactly 32 bytes");
    }
    keyBytes = new Uint8Array(privateKey);
  }
  const expanded = blake2b(keyBytes, 64);
  try {
    expanded[0] &= 248;
    expanded[31] &= 127;
    expanded[31] |= 64;
    return modL(leBytesToBigInt(expanded.subarray(0, 32)));
  } finally {
    expanded.fill(0);
    keyBytes.fill(0);
  }
}

/**
 * Trusted dealer Shamir secret sharing (for migration of an existing Nano key
 * or quick demos). Prefer 2-round Pedersen DKG for high-value custody so no
 * single machine ever sees the full group secret scalar.
 *
 * Splitting an existing key does not revoke it: whoever holds the original private key or its seed
 * can still spend alone. Move funds to a DKG address if that matters.
 *
 * The dealer knows the address from the start. Do not fund it or delete the dealer's shares before
 * verifyKeyConfirmations() accepts a confirmation from every participant.
 *
 * Send each participant its ExportedKeyPackage privately plus the publicKeyPackage. Participants must
 * accept them with receiveDealerShare() and confirmGroupKey(), not by importing them directly.
 */
export function trustedDealerKeygen(options: {
  threshold: number;
  maxSigners: number;
  /** Existing 32-byte Nano private key (as wallets export it), hex or bytes. */
  existingPrivateKey?: string | Uint8Array;
  /**
   * Existing signing scalar already reduced mod L (32B LE hex or bytes). This is NOT a Nano private
   * key; use existingPrivateKey for that.
   */
  existingSecretScalar?: string | Uint8Array;
  /** Address the existing key controls. Required with either option above; must match. */
  expectedAddress?: string;
}): DealerKeygenResult {
  const { threshold, maxSigners } = options;
  assertValidThresholdParams(threshold, maxSigners);

  let fixedSecret: bigint | undefined;
  if (options.existingPrivateKey !== undefined && options.existingSecretScalar !== undefined) {
    throw new FrostError("INVALID_OPTION", "Pass existingPrivateKey or existingSecretScalar, not both");
  }
  if (options.existingPrivateKey !== undefined) {
    fixedSecret = nanoPrivateKeyToScalar(options.existingPrivateKey);
  } else if (options.existingSecretScalar !== undefined) {
    if (typeof options.existingSecretScalar === "string") {
      fixedSecret = hexToScalar(options.existingSecretScalar);
    } else {
      fixedSecret = leBytesToScalar(options.existingSecretScalar);
    }
    if (fixedSecret === 0n) {
      throw new FrostError("ZERO_SECRET", "existingSecretScalar must be non-zero");
    }
  }
  if (fixedSecret !== undefined) {
    const expected =
      typeof options.expectedAddress === "string" ? nanoAddressToPublicKey(options.expectedAddress) : null;
    if (!expected) {
      throw new FrostError(
        "EXPECTED_ADDRESS_REQUIRED",
        "expectedAddress (the address the existing key controls) is required when importing a key"
      );
    }
    if (publicKeyToNanoAddress(encodePoint(scalarMulBase(fixedSecret))) !== publicKeyToNanoAddress(expected)) {
      throw new FrostError(
        "ADDRESS_MISMATCH",
        "The supplied key does not control expectedAddress (is it a Nano private key passed as existingSecretScalar?)"
      );
    }
  }

  const coeffs = generatePolynomial(threshold, fixedSecret);
  const groupPoint = scalarMulBase(coeffs[0]);
  if (groupPoint.is0()) {
    coeffs.fill(0n);
    throw new FrostError("IDENTITY_GROUP_KEY", "Group public key resolved to identity");
  }
  const groupPublicKey = encodePointHex(groupPoint);
  const groupAddress = publicKeyToNanoAddress(encodePoint(groupPoint));
  const vssCommitment = commitPolynomial(coeffs).map(encodePointHex);

  const verifyingShares: Record<string, string> = {};
  const keyPackages: Record<string, KeyPackage> = {};

  for (let i = 1; i <= maxSigners; i++) {
    const shareScalar = evalPolynomial(coeffs, BigInt(i));
    const Yi = scalarMulBase(shareScalar);
    if (Yi.is0()) {
      coeffs.fill(0n);
      throw new FrostError("IDENTITY_VERIFYING_SHARE", `Participant ${i} share resolved to identity`);
    }
    const verifyingShare = encodePointHex(Yi);
    verifyingShares[String(i)] = verifyingShare;
    keyPackages[String(i)] = {
      ciphersuite: CIPHERSUITE,
      id: i,
      threshold,
      maxSigners,
      signingShare: new SecretShareValue(scalarToLeBytes(shareScalar)),
      verifyingShare,
      groupPublicKey,
      groupAddress,
    };
  }

  // Zero polynomial coefficients in memory.
  coeffs.fill(0n);

  return {
    keyPackages,
    publicKeyPackage: {
      ciphersuite: CIPHERSUITE,
      threshold,
      maxSigners,
      verifyingShares,
      groupPublicKey,
      groupAddress,
      vssCommitment,
    },
  };
}

/**
 * Participant side of trusted-dealer key generation (RFC 9591 Appendix C.2 vss_verify): checks the
 * received share against the dealer's published coefficient commitments. The result stays pending
 * until every participant confirms seeing the same commitments (see PendingGroupKey for the steps,
 * including storing the share with exportPendingKey() before confirming).
 */
export function receiveDealerShare(params: {
  ceremonyId: string;
  keyPackage: ExportedKeyPackage;
  publicKeyPackage: PublicKeyPackage;
}): PendingGroupKey {
  const digest = computeDealerDigest(params.ceremonyId, params.publicKeyPackage);
  const publicKeyPackage = verifyPublicKeyPackage(params.publicKeyPackage);
  const keyPackage = importKeyPackage(params.keyPackage, publicKeyPackage);
  return new PendingGroupKey(params.ceremonyId, digest, keyPackage, publicKeyPackage);
}

/**
 * Pedersen DKG Round 1:
 * Participant `id` samples a random degree (t - 1) polynomial, computes Feldman
 * VSS commitments C_0..C_{t-1}, and creates a Schnorr PoK of C_0.
 */
export function dkgRound1(options: {
  id: ParticipantId;
  threshold: number;
  maxSigners: number;
  /** Ceremony ID shared by all participants, bound into the PoK. Never reuse one (generateCeremonyId()). */
  ceremonyId: string;
}): {
  secretPackage: DkgRound1SecretPackage;
  round1Package: DkgRound1Package;
} {
  const { id, threshold, maxSigners, ceremonyId } = options;
  assertValidCeremonyId(ceremonyId);
  assertValidParticipantId(id);
  assertValidThresholdParams(threshold, maxSigners);
  if (id > maxSigners) {
    throw new FrostError(
      "INVALID_PARTICIPANT_ID",
      `Participant ID ${id} exceeds maxSigners ${maxSigners}`
    );
  }

  const coeffs = generatePolynomial(threshold);
  const commitmentPoints = commitPolynomial(coeffs);
  const proofOfKnowledge = createProofOfKnowledge(id, coeffs[0], commitmentPoints[0], ceremonyId);

  const commitmentsHex = commitmentPoints.map(encodePointHex);
  const round1Package: DkgRound1Package = {
    id,
    threshold,
    maxSigners,
    commitments: commitmentsHex,
    proofOfKnowledge,
  };
  const publicClone: DkgRound1Package = {
    id,
    threshold,
    maxSigners,
    commitments: [...commitmentsHex],
    proofOfKnowledge: { ...proofOfKnowledge },
  };

  const secretCoeffs = coeffs.map((c) => new SecretShareValue(scalarToLeBytes(c)));
  coeffs.fill(0n);

  const secretPackage: DkgRound1SecretPackage = {
    ceremonyId,
    id,
    threshold,
    maxSigners,
    round1Package,
    coefficients: secretCoeffs,
    zeroize() {
      for (const c of secretCoeffs) c.zeroize();
    },
    toJSON() {
      return JSON.stringify({
        id,
        threshold,
        maxSigners,
        coefficients: "[REDACTED]",
      });
    },
  };

  return { secretPackage, round1Package: publicClone };
}

/** Uses the ceremony ID fixed in Round 1; a caller-supplied one may only repeat it. */
function resolveCeremonyId(stored: string, supplied: string | undefined): string {
  assertValidCeremonyId(stored);
  if (supplied !== undefined && supplied !== stored) {
    throw new FrostError("CEREMONY_MISMATCH", "ceremonyId differs from the one used in DKG Round 1");
  }
  return stored;
}

function readSecretShareScalar(sv: SecretShareValue): bigint {
  const bytes = sv.toBytes();
  let s = 0n;
  for (let i = 31; i >= 0; i--) {
    s = (s << 8n) | BigInt(bytes[i]);
  }
  bytes.fill(0);
  return s;
}

/**
 * Pedersen DKG Round 2:
 * Verifies every peer's Round 1 Schnorr PoK and commitment count (throwing FrostBlameError
 * attributing any malicious peer), then evaluates f_i(j) for every peer j != i.
 * Secret polynomial coefficients are zeroed before returning.
 */
export function dkgRound2(
  round1Secret: DkgRound1SecretPackage,
  peerRound1Packages: readonly DkgRound1Package[],
  expectedCeremonyId?: string
): {
  secretPackage: DkgRound2SecretPackage;
  outboundShares: Record<string, DkgRound2SharePackage>;
} {
  const { id, threshold, maxSigners } = round1Secret;
  const ceremonyId = resolveCeremonyId(round1Secret.ceremonyId, expectedCeremonyId);
  assertValidParticipantId(id);
  assertValidThresholdParams(threshold, maxSigners);
  if (id > maxSigners) {
    throw new FrostError(
      "INVALID_PARTICIPANT_ID",
      `Participant ID ${id} exceeds maxSigners ${maxSigners}`
    );
  }

  const expectedPeers = maxSigners - 1;
  if (peerRound1Packages.length !== expectedPeers) {
    throw new FrostError(
      "INVALID_PEER_COUNT",
      `Expected ${expectedPeers} peer Round 1 packages, got ${peerRound1Packages.length}`
    );
  }

  const seen = new Set<number>([id]);
  for (const pkg of peerRound1Packages) {
    assertValidParticipantId(pkg.id);
    if (seen.has(pkg.id)) {
      throw new FrostBlameError(pkg.id, "DUPLICATE_PARTICIPANT", "Duplicate Round 1 package");
    }
    if (pkg.id > maxSigners) {
      throw new FrostBlameError(
        pkg.id,
        "INVALID_PARTICIPANT_ID",
        `Participant ID ${pkg.id} exceeds maxSigners ${maxSigners}`
      );
    }
    seen.add(pkg.id);

    if (pkg.threshold !== threshold || pkg.maxSigners !== maxSigners) {
      throw new FrostBlameError(
        pkg.id,
        "PARAMETER_MISMATCH",
        `Mismatched DKG parameters (expected t=${threshold}, n=${maxSigners})`
      );
    }
    if (!Array.isArray(pkg.commitments) || pkg.commitments.length !== threshold) {
      throw new FrostBlameError(
        pkg.id,
        "INVALID_COMMITMENTS",
        `Expected ${threshold} VSS commitments, got ${pkg.commitments?.length ?? 0}`
      );
    }
    // Validate every commitment point strictly (canonical, non-identity, torsion-free).
    for (let k = 0; k < pkg.commitments.length; k++) {
      try {
        decodePointStrict(pkg.commitments[k]);
      } catch (err) {
        throw new FrostBlameError(
          pkg.id,
          "INVALID_COMMITMENT_POINT",
          `Invalid commitment C_${k}: ${err instanceof Error ? err.message : String(err)}`
        );
      }
    }
    verifyDkgProofOfKnowledge(pkg, ceremonyId);
  }

  // Evaluate own polynomial for self and all peers, then zero coefficients.
  const coeffs = round1Secret.coefficients.map(readSecretShareScalar);
  let ownShare: SecretShareValue;
  const outboundShares: Record<string, DkgRound2SharePackage> = {};
  try {
    const ownShareScalar = evalPolynomial(coeffs, BigInt(id));
    ownShare = new SecretShareValue(scalarToLeBytes(ownShareScalar));

    for (const peer of peerRound1Packages) {
      const shareScalar = evalPolynomial(coeffs, BigInt(peer.id));
      outboundShares[String(peer.id)] = {
        from: id,
        to: peer.id,
        share: scalarToHex(shareScalar),
      };
    }
  } finally {
    coeffs.fill(0n);
    round1Secret.zeroize();
  }

  const secretPackage: DkgRound2SecretPackage = {
    ceremonyId,
    id,
    threshold,
    maxSigners,
    ownShare,
    ownRound1Package: round1Secret.round1Package,
    zeroize() {
      ownShare.zeroize();
    },
    toJSON() {
      return JSON.stringify({
        id,
        threshold,
        maxSigners,
        ownShare: "[REDACTED]",
      });
    },
  };

  return { secretPackage, outboundShares };
}

/**
 * Pedersen DKG Finalize:
 * Verifies every received Feldman VSS share s_{j->i}: [s_{j->i}]B === sum_{k=0}^{t-1} [i^k] C_{j,k}.
 * Throws FrostBlameError(j, ...) if peer j sent a bad share.
 * Computes long-term share s_i, group public key Y, and public verifying shares Y_m.
 *
 * Returns a PendingGroupKey, not an address. Passing these checks does NOT prove that the other
 * participants received the same commitments: store exportPendingKey(), exchange
 * createKeyConfirmation() messages, and call confirmGroupKey() before using or funding the key.
 */
export function dkgFinalize(
  round2Secret: DkgRound2SecretPackage,
  peerRound1Packages: readonly DkgRound1Package[],
  receivedShares: readonly DkgRound2SharePackage[],
  expectedCeremonyId?: string
): PendingGroupKey {
  const { id, threshold, maxSigners, ownRound1Package } = round2Secret;
  const ceremonyId = resolveCeremonyId(round2Secret.ceremonyId, expectedCeremonyId);
  assertValidParticipantId(id);
  assertValidThresholdParams(threshold, maxSigners);
  if (id > maxSigners) {
    throw new FrostError(
      "INVALID_PARTICIPANT_ID",
      `Participant ID ${id} exceeds maxSigners ${maxSigners}`
    );
  }
  if (
    ownRound1Package.id !== id ||
    !Array.isArray(ownRound1Package.commitments) ||
    ownRound1Package.commitments.length !== threshold
  ) {
    throw new FrostError("INVALID_OWN_COMMITMENTS", "Own Round 1 package does not match DKG parameters");
  }

  const expectedPeers = maxSigners - 1;
  if (peerRound1Packages.length !== expectedPeers) {
    throw new FrostError(
      "INVALID_PEER_COUNT",
      `Expected ${expectedPeers} peer Round 1 packages, got ${peerRound1Packages.length}`
    );
  }
  if (receivedShares.length !== expectedPeers) {
    throw new FrostError(
      "INVALID_SHARE_COUNT",
      `Expected ${expectedPeers} received Round 2 shares, got ${receivedShares.length}`
    );
  }

  // Re-verify all Round 1 packages (including caller-supplied packages) to ensure standalone safety.
  const allRound1 = new Map<ParticipantId, EdPoint[]>();
  const ownCommitPoints = ownRound1Package.commitments.map(decodePointStrict);
  allRound1.set(id, ownCommitPoints);

  for (const pkg of peerRound1Packages) {
    assertValidParticipantId(pkg.id);
    if (allRound1.has(pkg.id)) {
      throw new FrostBlameError(pkg.id, "DUPLICATE_PARTICIPANT", "Duplicate Round 1 package");
    }
    if (pkg.id > maxSigners) {
      throw new FrostBlameError(
        pkg.id,
        "INVALID_PARTICIPANT_ID",
        `Participant ID ${pkg.id} exceeds maxSigners ${maxSigners}`
      );
    }
    if (pkg.threshold !== threshold || pkg.maxSigners !== maxSigners) {
      throw new FrostBlameError(pkg.id, "PARAMETER_MISMATCH", "Mismatched DKG parameters");
    }
    if (!Array.isArray(pkg.commitments) || pkg.commitments.length !== threshold) {
      throw new FrostBlameError(pkg.id, "INVALID_COMMITMENTS", "Invalid commitment count");
    }
    let points: EdPoint[];
    try {
      points = pkg.commitments.map(decodePointStrict);
    } catch (err) {
      throw new FrostBlameError(
        pkg.id,
        "INVALID_COMMITMENT_POINT",
        err instanceof Error ? err.message : String(err)
      );
    }
    verifyDkgProofOfKnowledge(pkg, ceremonyId);
    allRound1.set(pkg.id, points);
  }

  // Verify every received share against sender's Feldman VSS commitments.
  const seenSenders = new Set<number>();
  let aggregatedShare = readSecretShareScalar(round2Secret.ownShare);
  round2Secret.zeroize();

  for (const sharePkg of receivedShares) {
    assertValidParticipantId(sharePkg.from);
    if (sharePkg.to !== id) {
      throw new FrostBlameError(
        sharePkg.from,
        "WRONG_RECIPIENT",
        `Share addressed to ${sharePkg.to}, expected ${id}`
      );
    }
    if (sharePkg.from === id || seenSenders.has(sharePkg.from)) {
      throw new FrostBlameError(sharePkg.from, "DUPLICATE_SHARE", "Duplicate or self share");
    }
    const senderCommitments = allRound1.get(sharePkg.from);
    if (!senderCommitments) {
      throw new FrostBlameError(
        sharePkg.from,
        "UNKNOWN_SENDER",
        "No Round 1 commitment found for share sender"
      );
    }
    seenSenders.add(sharePkg.from);

    let sji: bigint;
    try {
      sji = hexToScalar(sharePkg.share);
    } catch (err) {
      throw new FrostBlameError(
        sharePkg.from,
        "INVALID_SHARE",
        `Malformed share: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    const lhs = scalarMulBase(sji);
    const rhs = evalCommitmentPolynomial(senderCommitments, BigInt(id));
    if (!lhs.equals(rhs)) {
      throw new FrostBlameError(
        sharePkg.from,
        "INVALID_VSS_SHARE",
        "Feldman VSS share verification failed"
      );
    }

    aggregatedShare = modL(aggregatedShare + sji);
  }

  // Sum all commitments coefficient-wise: the group polynomial's commitments, with Y = C_0.
  const groupCommitments: EdPoint[] = Array.from({ length: threshold }, () => IDENTITY);
  for (let m = 1; m <= maxSigners; m++) {
    const c = allRound1.get(m);
    if (!c) {
      throw new FrostError("MISSING_PARTICIPANT", `Missing Round 1 package for participant ${m}`);
    }
    for (let k = 0; k < threshold; k++) groupCommitments[k] = groupCommitments[k].add(c[k]);
  }
  const groupPoint = groupCommitments[0];
  if (groupPoint.is0()) {
    throw new FrostError("IDENTITY_GROUP_KEY", "Aggregated group public key resolved to identity");
  }
  const groupPublicKey = encodePointHex(groupPoint);
  const groupAddress = publicKeyToNanoAddress(encodePoint(groupPoint));

  // Compute verifying share Y_m = sum_{k=0}^{t-1} [m^k] C_k for every m.
  const verifyingShares: Record<string, string> = {};
  for (let m = 1; m <= maxSigners; m++) {
    const ym = evalCommitmentPolynomial(groupCommitments, BigInt(m));
    if (ym.is0()) {
      throw new FrostError(
        "IDENTITY_VERIFYING_SHARE",
        `Verifying share Y_${m} resolved to identity`
      );
    }
    verifyingShares[String(m)] = encodePointHex(ym);
  }

  // Self-consistency check: [s_i]B === Y_i.
  const selfPub = scalarMulBase(aggregatedShare);
  if (encodePointHex(selfPub) !== verifyingShares[String(id)]) {
    throw new FrostError("SELF_VERIFY_FAILED", "Computed signing share does not match Y_i");
  }

  const keyPackage: KeyPackage = {
    ciphersuite: CIPHERSUITE,
    id,
    threshold,
    maxSigners,
    signingShare: new SecretShareValue(scalarToLeBytes(aggregatedShare)),
    verifyingShare: verifyingShares[String(id)],
    groupPublicKey,
    groupAddress,
  };

  const publicKeyPackage: PublicKeyPackage = {
    ciphersuite: CIPHERSUITE,
    threshold,
    maxSigners,
    verifyingShares,
    groupPublicKey,
    groupAddress,
    vssCommitment: groupCommitments.map(encodePointHex),
  };

  const transcriptDigest = computeDkgTranscriptDigest({
    ceremonyId,
    threshold,
    maxSigners,
    round1Packages: [ownRound1Package, ...peerRound1Packages],
  });
  return new PendingGroupKey(ceremonyId, transcriptDigest, keyPackage, publicKeyPackage);
}

/** Explicit opt-in export helper when persisting a KeyPackage to an encrypted store. */
export function exportKeyPackage(pkg: KeyPackage): ExportedKeyPackage {
  return {
    ciphersuite: pkg.ciphersuite,
    id: pkg.id,
    threshold: pkg.threshold,
    maxSigners: pkg.maxSigners,
    signingShareHex: pkg.signingShare.exportHex(),
    verifyingShare: pkg.verifyingShare,
    groupPublicKey: pkg.groupPublicKey,
    groupAddress: pkg.groupAddress,
  };
}

/**
 * Reloads an ExportedKeyPackage that this participant already confirmed and stored. Checks
 * [s_i]B === Y_i and that the share belongs to `expectedPublicKeyPackage`, which must come from
 * confirmGroupKey() and not from whoever supplied the key package. To accept a share from a dealer
 * for the first time use receiveDealerShare().
 */
export function importKeyPackage(
  data: ExportedKeyPackage,
  expectedPublicKeyPackage: PublicKeyPackage
): KeyPackage {
  if (!data || typeof data !== "object" || data.ciphersuite !== CIPHERSUITE) {
    throw new FrostError("UNSUPPORTED_CIPHERSUITE", `Unsupported ciphersuite: ${data?.ciphersuite}`);
  }
  if (!expectedPublicKeyPackage) {
    throw new FrostError(
      "PUBLIC_KEY_PACKAGE_REQUIRED",
      "expectedPublicKeyPackage is required to detect inconsistent shares or a substituted group key"
    );
  }
  const expected = verifyPublicKeyPackage(expectedPublicKeyPackage);
  assertValidParticipantId(data.id);
  assertValidThresholdParams(data.threshold, data.maxSigners);
  if (data.id > data.maxSigners) {
    throw new FrostError("INVALID_PARTICIPANT_ID", "Participant ID exceeds maxSigners");
  }
  const s = hexToScalar(data.signingShareHex);
  const Yi = decodePointStrict(data.verifyingShare);
  if (!scalarMulBase(s).equals(Yi)) {
    throw new FrostError("INVALID_KEY_PACKAGE", "signingShare does not match verifyingShare");
  }
  const Y = decodePointStrict(data.groupPublicKey);
  const derivedAddress = publicKeyToNanoAddress(encodePoint(Y));
  if (derivedAddress !== data.groupAddress) {
    throw new FrostError("INVALID_KEY_PACKAGE", "groupAddress does not match groupPublicKey");
  }
  const verifyingShareHex = encodePointHex(Yi);
  const groupPublicKeyHex = encodePointHex(Y);
  if (
    expected.threshold !== data.threshold ||
    expected.maxSigners !== data.maxSigners ||
    expected.groupPublicKey !== groupPublicKeyHex ||
    expected.verifyingShares[String(data.id)] !== verifyingShareHex
  ) {
    throw new FrostError(
      "KEY_PACKAGE_MISMATCH",
      "ExportedKeyPackage does not match authenticated PublicKeyPackage"
    );
  }
  return {
    ciphersuite: CIPHERSUITE,
    id: data.id,
    threshold: data.threshold,
    maxSigners: data.maxSigners,
    signingShare: new SecretShareValue(scalarToLeBytes(s)),
    verifyingShare: verifyingShareHex,
    groupPublicKey: groupPublicKeyHex,
    groupAddress: derivedAddress,
  };
}
