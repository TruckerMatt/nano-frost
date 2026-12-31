// Two-round FROST threshold signing (RFC 9591) for Ed25519-BLAKE2b-512.

import { randomBytes } from "node:crypto";
import {
  assertValidParticipantId,
  assertValidThresholdParams,
  computeBindingFactors,
  computeChallenge,
  computeGroupCommitment,
  decodePointStrict,
  decodeSigningCommitments,
  encodePointHex,
  hashH3,
  hexToScalar,
  lagrangeCoefficient,
  modL,
  scalarMul,
  scalarMulBase,
  scalarToHex,
  verifyNanoSignature,
} from "./math.js";
import {
  CIPHERSUITE,
  FrostBlameError,
  FrostError,
  type FrostSignature,
  type KeyPackage,
  type ParticipantId,
  type PublicKeyPackage,
  type SignatureShare,
  type SigningCommitments,
} from "./types.js";

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/** Generates a single non-zero nonce scalar per RFC 9591 §4.1 (H3(random(32) || secret)). */
function generateNonceScalar(secretBytes: Uint8Array): bigint {
  while (true) {
    const rand = randomBytes(32);
    const input = concatBytes(rand, secretBytes);
    const nonce = hashH3(input);
    rand.fill(0);
    input.fill(0);
    if (nonce !== 0n) return nonce;
  }
}

/**
 * Single-use secret signing nonces with private fields and redaction.
 * Calling consume() permanently wipes the nonces before any signing math runs,
 * making accidental nonce reuse (catastrophic private-key extraction) impossible.
 */
export class FrostSigningNonces {
  readonly id: ParticipantId;
  #hiding: bigint;
  #binding: bigint;
  #consumed = false;
  readonly #commitments: SigningCommitments;

  constructor(
    id: ParticipantId,
    hiding: bigint,
    binding: bigint,
    commitments: SigningCommitments
  ) {
    this.id = id;
    this.#hiding = hiding;
    this.#binding = binding;
    this.#commitments = { ...commitments };
  }

  /** Returns a defensive copy of the public commitments matching these nonces. */
  get commitments(): SigningCommitments {
    return { ...this.#commitments };
  }

  /** Whether this nonce pair has already been consumed/destroyed. */
  get isConsumed(): boolean {
    return this.#consumed;
  }

  /**
   * Atomically retrieves and zeroes both secret nonces.
   * Throws FrostError("NONCE_ALREADY_CONSUMED") on any second call.
   */
  consume(): { hiding: bigint; binding: bigint } {
    if (this.#consumed) {
      throw new FrostError(
        "NONCE_ALREADY_CONSUMED",
        `Signing nonces for participant ${this.id} have already been consumed`
      );
    }
    this.#consumed = true;
    const hiding = this.#hiding;
    const binding = this.#binding;
    this.#hiding = 0n;
    this.#binding = 0n;
    if (hiding === 0n || binding === 0n) {
      throw new FrostError(
        "NONCE_ZEROED",
        `Signing nonces for participant ${this.id} are zeroed`
      );
    }
    return { hiding, binding };
  }

  /** Explicitly destroys unused nonces. */
  zeroize(): void {
    this.#consumed = true;
    this.#hiding = 0n;
    this.#binding = 0n;
  }

  toJSON(): Record<string, unknown> {
    return {
      id: this.id,
      consumed: this.#consumed,
      hiding: "[REDACTED]",
      binding: "[REDACTED]",
      commitments: this.#commitments,
    };
  }

  toString(): string {
    return `FrostSigningNonces(id=${this.id}, consumed=${this.#consumed}, [REDACTED])`;
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return this.toString();
  }
}

/**
 * FROST Signing Round 1:
 * Samples a fresh one-time nonce pair (d_i, e_i) mixed with the participant's secret share
 * and returns the secret FrostSigningNonces object plus public SigningCommitments (D_i, E_i).
 */
export function signRound1(keyPackage: KeyPackage): {
  nonces: FrostSigningNonces;
  commitments: SigningCommitments;
} {
  if (keyPackage.ciphersuite !== CIPHERSUITE) {
    throw new FrostError("UNSUPPORTED_CIPHERSUITE", `Unsupported ciphersuite: ${keyPackage.ciphersuite}`);
  }
  assertValidParticipantId(keyPackage.id);
  assertValidThresholdParams(keyPackage.threshold, keyPackage.maxSigners);
  if (keyPackage.id > keyPackage.maxSigners) {
    throw new FrostError(
      "INVALID_PARTICIPANT_ID",
      `Participant ID ${keyPackage.id} exceeds maxSigners ${keyPackage.maxSigners}`
    );
  }

  const secretBytes = keyPackage.signingShare.toBytes();
  let di: bigint;
  let ei: bigint;
  try {
    di = generateNonceScalar(secretBytes);
    ei = generateNonceScalar(secretBytes);
  } finally {
    secretBytes.fill(0);
  }

  const D = scalarMulBase(di);
  const E = scalarMulBase(ei);
  if (D.is0() || E.is0()) {
    throw new FrostError("IDENTITY_COMMITMENT", "Generated commitment resolved to identity");
  }

  const commitments: SigningCommitments = {
    id: keyPackage.id,
    hiding: encodePointHex(D),
    binding: encodePointHex(E),
  };

  return {
    nonces: new FrostSigningNonces(keyPackage.id, di, ei, commitments),
    commitments,
  };
}

function readSigningShareScalar(keyPackage: KeyPackage): bigint {
  const bytes = keyPackage.signingShare.toBytes();
  let s = 0n;
  for (let i = 31; i >= 0; i--) {
    s = (s << 8n) | BigInt(bytes[i]);
  }
  bytes.fill(0);
  return s;
}

/**
 * FROST Signing Round 2:
 * Consumes (and destroys) `nonces` BEFORE validating inputs so a malicious
 * coordinator cannot trick a signer into reusing nonces via forced errors.
 *
 * UNSAFE for Nano blocks received from someone else: `message` is an opaque hash, so this cannot tell
 * a small payment from one that empties the account. Use signNanoBlockRound2() instead. If you must
 * call this directly, rebuild the hash yourself from block fields you have checked.
 *
 * Returns the participant's partial signature share z_i.
 */
export function signRound2(params: {
  keyPackage: KeyPackage;
  nonces: FrostSigningNonces;
  commitments: readonly SigningCommitments[];
  message: Uint8Array;
}): SignatureShare {
  const { keyPackage, nonces, commitments, message } = params;

  // Burn-before-validate: permanently consume nonces immediately!
  const { hiding: di, binding: ei } = nonces.consume();

  if (keyPackage.ciphersuite !== CIPHERSUITE) {
    throw new FrostError("UNSUPPORTED_CIPHERSUITE", `Unsupported ciphersuite: ${keyPackage.ciphersuite}`);
  }
  assertValidParticipantId(keyPackage.id);
  assertValidThresholdParams(keyPackage.threshold, keyPackage.maxSigners);
  if (keyPackage.id > keyPackage.maxSigners) {
    throw new FrostError(
      "INVALID_PARTICIPANT_ID",
      `Participant ID ${keyPackage.id} exceeds maxSigners ${keyPackage.maxSigners}`
    );
  }
  if (nonces.id !== keyPackage.id) {
    throw new FrostError(
      "NONCE_ID_MISMATCH",
      `Nonces belong to participant ${nonces.id}, keyPackage is for ${keyPackage.id}`
    );
  }
  if (!(message instanceof Uint8Array)) {
    throw new FrostError("INVALID_MESSAGE", "Message must be a Uint8Array");
  }
  if (commitments.length < keyPackage.threshold || commitments.length > keyPackage.maxSigners) {
    throw new FrostError(
      "INVALID_COMMITMENT_COUNT",
      `Expected between ${keyPackage.threshold} and ${keyPackage.maxSigners} commitments, got ${commitments.length}`
    );
  }

  // Verify our own commitment appears unmodified in the commitment list.
  const ownCommitted = commitments.find((c) => c.id === keyPackage.id);
  if (!ownCommitted) {
    throw new FrostError(
      "MISSING_OWN_COMMITMENT",
      `Own commitment for participant ${keyPackage.id} is missing from commitment list`
    );
  }
  const expectedOwn = nonces.commitments;
  if (
    typeof ownCommitted.hiding !== "string" ||
    typeof ownCommitted.binding !== "string" ||
    ownCommitted.hiding.toLowerCase() !== expectedOwn.hiding.toLowerCase() ||
    ownCommitted.binding.toLowerCase() !== expectedOwn.binding.toLowerCase()
  ) {
    throw new FrostError(
      "COMMITMENT_TAMPERED",
      "Own commitment in signing package does not match generated nonces"
    );
  }

  // Validate all commitment IDs are within [1, maxSigners].
  for (const c of commitments) {
    assertValidParticipantId(c.id);
    if (c.id > keyPackage.maxSigners) {
      throw new FrostError(
        "INVALID_PARTICIPANT_ID",
        `Commitment participant ID ${c.id} exceeds maxSigners ${keyPackage.maxSigners}`
      );
    }
  }

  const Y = decodePointStrict(keyPackage.groupPublicKey);
  const bindingFactors = computeBindingFactors(Y, commitments, message);
  const R = computeGroupCommitment(commitments, bindingFactors);
  const c = computeChallenge(R, Y, message);

  const signerIds = commitments.map((com) => com.id);
  const lambdaI = lagrangeCoefficient(keyPackage.id, signerIds);
  const rhoI = bindingFactors.get(keyPackage.id)!;

  const si = readSigningShareScalar(keyPackage);
  const zi = modL(di + modL(ei * rhoI) + modL(modL(lambdaI * si) * c));

  // Self-check partial share consistency before sending.
  const { D: Di, E: Ei } = decodeSigningCommitments(ownCommitted);
  const Yi = decodePointStrict(keyPackage.verifyingShare);
  if (!scalarMulBase(zi).equals(Di.add(scalarMul(Ei, rhoI)).add(scalarMul(Yi, modL(lambdaI * c))))) {
    throw new FrostError("SELF_SHARE_INVALID", "Computed partial signature failed self-verification");
  }

  return {
    id: keyPackage.id,
    share: scalarToHex(zi),
  };
}

/**
 * FROST Signature Aggregation:
 * Verifies every individual partial signature share against Y_i (attributing any
 * bad share with FrostBlameError(id, ...)), sums z = sum_i z_i mod L, and performs
 * a final standard Ed25519-BLAKE2b-512 verification against the group public key Y.
 */
export function aggregateSignatures(params: {
  publicKeyPackage: PublicKeyPackage;
  commitments: readonly SigningCommitments[];
  signatureShares: readonly SignatureShare[];
  message: Uint8Array;
}): FrostSignature {
  const { publicKeyPackage, commitments, signatureShares, message } = params;
  if (publicKeyPackage.ciphersuite !== CIPHERSUITE) {
    throw new FrostError(
      "UNSUPPORTED_CIPHERSUITE",
      `Unsupported ciphersuite: ${publicKeyPackage.ciphersuite}`
    );
  }
  assertValidThresholdParams(publicKeyPackage.threshold, publicKeyPackage.maxSigners);
  if (!(message instanceof Uint8Array)) {
    throw new FrostError("INVALID_MESSAGE", "Message must be a Uint8Array");
  }
  if (
    commitments.length < publicKeyPackage.threshold ||
    commitments.length > publicKeyPackage.maxSigners
  ) {
    throw new FrostError(
      "INVALID_COMMITMENT_COUNT",
      `Expected between ${publicKeyPackage.threshold} and ${publicKeyPackage.maxSigners} commitments, got ${commitments.length}`
    );
  }
  if (signatureShares.length !== commitments.length) {
    throw new FrostError(
      "SHARE_COMMITMENT_MISMATCH",
      `Expected ${commitments.length} signature shares, got ${signatureShares.length}`
    );
  }

  const Y = decodePointStrict(publicKeyPackage.groupPublicKey);
  const bindingFactors = computeBindingFactors(Y, commitments, message);
  const R = computeGroupCommitment(commitments, bindingFactors);
  const c = computeChallenge(R, Y, message);

  const commitmentById = new Map<ParticipantId, SigningCommitments>();
  for (const com of commitments) {
    assertValidParticipantId(com.id);
    if (com.id > publicKeyPackage.maxSigners) {
      throw new FrostBlameError(
        com.id,
        "INVALID_PARTICIPANT_ID",
        `Participant ID ${com.id} exceeds maxSigners ${publicKeyPackage.maxSigners}`
      );
    }
    commitmentById.set(com.id, com);
  }

  const signerIds = [...commitmentById.keys()];
  const seenShares = new Set<number>();
  let z = 0n;

  for (const sigShare of signatureShares) {
    assertValidParticipantId(sigShare.id);
    if (seenShares.has(sigShare.id)) {
      throw new FrostBlameError(sigShare.id, "DUPLICATE_SHARE", "Duplicate signature share");
    }
    const com = commitmentById.get(sigShare.id);
    if (!com) {
      throw new FrostBlameError(
        sigShare.id,
        "UNKNOWN_SIGNER",
        "No matching commitment found for signature share"
      );
    }
    seenShares.add(sigShare.id);

    const verifyingShareKey = String(sigShare.id);
    const verifyingShareHex = Object.hasOwn(publicKeyPackage.verifyingShares, verifyingShareKey)
      ? publicKeyPackage.verifyingShares[verifyingShareKey]
      : undefined;
    if (!verifyingShareHex) {
      throw new FrostBlameError(
        sigShare.id,
        "MISSING_VERIFYING_SHARE",
        "Missing verifying share in PublicKeyPackage"
      );
    }

    let zi: bigint;
    try {
      zi = hexToScalar(sigShare.share);
    } catch (err) {
      throw new FrostBlameError(
        sigShare.id,
        "INVALID_SHARE_ENCODING",
        `Malformed signature share: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    const Yi = decodePointStrict(verifyingShareHex);
    const { D: Di, E: Ei } = decodeSigningCommitments(com);
    const rhoI = bindingFactors.get(sigShare.id)!;
    const lambdaI = lagrangeCoefficient(sigShare.id, signerIds);

    const lhs = scalarMulBase(zi);
    const rhs = Di.add(scalarMul(Ei, rhoI)).add(scalarMul(Yi, modL(lambdaI * c)));
    if (!lhs.equals(rhs)) {
      throw new FrostBlameError(
        sigShare.id,
        "INVALID_SIGNATURE_SHARE",
        "Partial signature share failed verification"
      );
    }

    z = modL(z + zi);
  }

  const RHex = encodePointHex(R);
  const zHex = scalarToHex(z);
  const signature = `${RHex}${zHex}`;

  if (!verifyNanoSignature(publicKeyPackage.groupPublicKey, signature, message)) {
    throw new FrostError(
      "AGGREGATE_VERIFY_FAILED",
      "Aggregated signature failed final Ed25519-BLAKE2b-512 verification"
    );
  }

  return {
    R: RHex,
    z: zHex,
    signature,
  };
}
