// Edwards25519 scalar/point math and RFC 9591 BLAKE2b-512 domain-separated hashes
// for FROST-ED25519-BLAKE2B-NANO-v1.

import { randomBytes, timingSafeEqual } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519";
import { blake2b, bytesToHex, hexToBytes } from "./blake2b.js";
import { assertValidCeremonyId } from "./encoding.js";
import {
  CIPHERSUITE,
  FrostBlameError,
  FrostError,
  type HexString,
  type ParticipantId,
  type SigningCommitments,
} from "./types.js";

export type EdPoint = InstanceType<typeof ed25519.ExtendedPoint>;

export const ExtendedPoint = ed25519.ExtendedPoint;
export const BASE: EdPoint = ExtendedPoint.BASE;
export const IDENTITY: EdPoint = ExtendedPoint.ZERO;
export const CURVE_ORDER: bigint = ed25519.CURVE.n;
export const FIELD_PRIME: bigint = ed25519.CURVE.Fp.ORDER;

const CONTEXT_BYTES = new TextEncoder().encode(CIPHERSUITE);
const TAG_RHO = new TextEncoder().encode("rho");
const TAG_NONCE = new TextEncoder().encode("nonce");
const TAG_MSG = new TextEncoder().encode("msg");
const TAG_COM = new TextEncoder().encode("com");
const TAG_DKG = new TextEncoder().encode("dkg");

const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const HEX128_RE = /^[0-9a-fA-F]{128}$/;

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/** Validates a non-zero participant identifier in [1, 255]. */
export function assertValidParticipantId(id: number): asserts id is ParticipantId {
  if (!Number.isInteger(id) || id < 1 || id > 255) {
    throw new FrostError(
      "INVALID_PARTICIPANT_ID",
      `Participant ID must be an integer in [1, 255], got ${String(id)}`
    );
  }
}

/** Validates threshold t and maxSigners n (2 <= t <= n <= 255). */
export function assertValidThresholdParams(threshold: number, maxSigners: number): void {
  if (!Number.isInteger(maxSigners) || maxSigners < 2 || maxSigners > 255) {
    throw new FrostError(
      "INVALID_MAX_SIGNERS",
      `maxSigners must be an integer in [2, 255], got ${String(maxSigners)}`
    );
  }
  if (!Number.isInteger(threshold) || threshold < 2 || threshold > maxSigners) {
    throw new FrostError(
      "INVALID_THRESHOLD",
      `threshold must be an integer in [2, maxSigners (${maxSigners})], got ${String(threshold)}`
    );
  }
}

/** Reduces an arbitrary bigint into [0, L - 1]. */
export function modL(a: bigint): bigint {
  const r = a % CURVE_ORDER;
  return r >= 0n ? r : r + CURVE_ORDER;
}

/** Computes modular inverse a^{-1} mod L via extended Euclidean algorithm. */
export function modInverse(a: bigint): bigint {
  let x = modL(a);
  if (x === 0n) {
    throw new FrostError("DIVISION_BY_ZERO", "Cannot invert zero scalar modulo L");
  }
  let t = 0n;
  let newT = 1n;
  let r = CURVE_ORDER;
  let newR = x;
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) {
    throw new FrostError("NOT_INVERTIBLE", "Scalar is not invertible modulo L");
  }
  return t < 0n ? t + CURVE_ORDER : t;
}

/** Safe scalar multiplication handling 0 mod L (returns IDENTITY instead of throwing). */
export function scalarMul(point: EdPoint, scalar: bigint): EdPoint {
  const s = modL(scalar);
  if (s === 0n) return IDENTITY;
  return point.multiply(s);
}

/** Safe base-point scalar multiplication handling 0 mod L. */
export function scalarMulBase(scalar: bigint): EdPoint {
  return scalarMul(BASE, scalar);
}

/** Reads an unsigned little-endian byte array into a bigint. */
export function leBytesToBigInt(bytes: Uint8Array): bigint {
  let out = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    out = (out << 8n) | BigInt(bytes[i]);
  }
  return out;
}

/** Parses a strictly canonical 32-byte little-endian scalar (0 <= s < L). */
export function leBytesToScalar(bytes: Uint8Array): bigint {
  if (bytes.length !== 32) {
    throw new FrostError("INVALID_SCALAR_LENGTH", "Scalar must be exactly 32 bytes");
  }
  const s = leBytesToBigInt(bytes);
  if (s >= CURVE_ORDER) {
    throw new FrostError("NON_CANONICAL_SCALAR", "Scalar must be strictly less than curve order L");
  }
  return s;
}

/** Parses a 64-byte digest reduced modulo L (little-endian). */
export function wideBytesToScalar(bytes: Uint8Array): bigint {
  if (bytes.length !== 64) {
    throw new FrostError("INVALID_DIGEST_LENGTH", "Wide scalar input must be exactly 64 bytes");
  }
  return modL(leBytesToBigInt(bytes));
}

/** Serializes a canonical scalar (0 <= s < L) as 32-byte little-endian. */
export function scalarToLeBytes(scalar: bigint): Uint8Array {
  if (scalar < 0n || scalar >= CURVE_ORDER) {
    throw new FrostError("SCALAR_OUT_OF_RANGE", "Scalar must be in [0, L - 1]");
  }
  const out = new Uint8Array(32);
  let tmp = scalar;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  return out;
}

/** Serializes a canonical scalar as 64-character lowercase LE hex. */
export function scalarToHex(scalar: bigint): HexString {
  return bytesToHex(scalarToLeBytes(scalar), false);
}

/** Parses a strictly canonical 64-character hex scalar (0 <= s < L). */
export function hexToScalar(hex: string): bigint {
  if (typeof hex !== "string" || !HEX64_RE.test(hex)) {
    throw new FrostError("INVALID_SCALAR_HEX", "Scalar must be a 64-character hex string");
  }
  return leBytesToScalar(hexToBytes(hex));
}

/** Parses a strictly canonical non-zero 64-character hex scalar (1 <= s < L). */
export function hexToNonZeroScalar(hex: string): bigint {
  const s = hexToScalar(hex);
  if (s === 0n) {
    throw new FrostError("ZERO_SCALAR", "Scalar must be non-zero");
  }
  return s;
}

/** Rejection-samples a uniformly random non-zero scalar in [1, L - 1]. */
export function randomScalar(): bigint {
  while (true) {
    const buf = randomBytes(32);
    // Curve order L is ~2^252.0001; masking top 3 bits keeps uniformity with ~2 iterations avg.
    buf[31] &= 0x1f;
    const s = leBytesToBigInt(buf);
    buf.fill(0);
    if (s > 0n && s < CURVE_ORDER) {
      return s;
    }
  }
}

/** Encodes an Ed25519 point to canonical 32-byte compressed representation. */
export function encodePoint(point: EdPoint): Uint8Array {
  return point.toRawBytes();
}

/** Encodes an Ed25519 point to 64-character lowercase hex. */
export function encodePointHex(point: EdPoint): HexString {
  return bytesToHex(point.toRawBytes(), false);
}

/**
 * Strictly decodes an Edwards25519 compressed point:
 * - exact 32 bytes (or 64 hex chars)
 * - canonical y coordinate (y < 2^255 - 19)
 * - rejects non-canonical negative zero (y == 0 && sign == 1)
 * - rejects identity point
 * - rejects small-order / non-torsion-free points (requires prime-order subgroup)
 */
export function decodePointStrict(hexOrBytes: string | Uint8Array): EdPoint {
  let bytes: Uint8Array;
  if (typeof hexOrBytes === "string") {
    if (!HEX64_RE.test(hexOrBytes)) {
      throw new FrostError("INVALID_POINT_HEX", "Point must be a 64-character hex string");
    }
    bytes = hexToBytes(hexOrBytes);
  } else {
    if (hexOrBytes.length !== 32) {
      throw new FrostError("INVALID_POINT_LENGTH", "Point must be exactly 32 bytes");
    }
    bytes = new Uint8Array(hexOrBytes);
  }

  // Check canonical y < p before calling fromBytes (which may accept non-canonical y in some libraries).
  const yBytes = new Uint8Array(bytes);
  const signBit = (yBytes[31] & 0x80) !== 0;
  yBytes[31] &= 0x7f;
  const y = leBytesToBigInt(yBytes);
  if (y >= FIELD_PRIME) {
    throw new FrostError("NON_CANONICAL_POINT", "Point y-coordinate is not canonical (< p)");
  }
  if (y === 0n && signBit) {
    throw new FrostError("NON_CANONICAL_POINT", "Point with y=0 and sign bit set is rejected");
  }

  let point: EdPoint;
  try {
    point = ExtendedPoint.fromBytes(bytes);
  } catch (err) {
    throw new FrostError(
      "INVALID_POINT",
      `Failed to decode Ed25519 point: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (point.is0()) {
    throw new FrostError("IDENTITY_POINT", "Identity point is not permitted");
  }
  if (!point.isTorsionFree()) {
    throw new FrostError("SMALL_ORDER_POINT", "Point is not in the prime-order subgroup");
  }

  return point;
}

/** Constant-time byte array equality check. */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/** RFC 9591 H1: binding factor hash (domain-separated BLAKE2b-512 -> scalar mod L). */
export function hashH1(data: Uint8Array): bigint {
  return wideBytesToScalar(blake2b(concatBytes(CONTEXT_BYTES, TAG_RHO, data), 64));
}

/**
 * H2: Signature challenge hash — MUST be raw BLAKE2b-512(R || Y || msg) mod L
 * with NO domain prefix so signatures are indistinguishable from standard Nano L1 Ed25519.
 */
export function hashH2(data: Uint8Array): bigint {
  return wideBytesToScalar(blake2b(data, 64));
}

/** RFC 9591 H3: nonce generation hash (domain-separated BLAKE2b-512 -> scalar mod L). */
export function hashH3(data: Uint8Array): bigint {
  return wideBytesToScalar(blake2b(concatBytes(CONTEXT_BYTES, TAG_NONCE, data), 64));
}

/** RFC 9591 H4: message digest hash (domain-separated BLAKE2b-512 -> 64 bytes). */
export function hashH4(msg: Uint8Array): Uint8Array {
  return blake2b(concatBytes(CONTEXT_BYTES, TAG_MSG, msg), 64);
}

/** RFC 9591 H5: commitment list digest hash (domain-separated BLAKE2b-512 -> 64 bytes). */
export function hashH5(encodedCommitmentList: Uint8Array): Uint8Array {
  return blake2b(concatBytes(CONTEXT_BYTES, TAG_COM, encodedCommitmentList), 64);
}

/** Domain-separated DKG Schnorr proof-of-knowledge challenge hash, bound to ceremonyId. */
export function hashDkgPok(
  participantId: ParticipantId,
  commitment0Bytes: Uint8Array,
  RBytes: Uint8Array,
  ceremonyId: string
): bigint {
  assertValidCeremonyId(ceremonyId);
  const idBytes = scalarToLeBytes(BigInt(participantId));
  const cidBytes = new TextEncoder().encode(ceremonyId);
  const lenBuf = new Uint8Array(4);
  new DataView(lenBuf.buffer).setUint32(0, cidBytes.length, false);
  return wideBytesToScalar(
    blake2b(concatBytes(CONTEXT_BYTES, TAG_DKG, lenBuf, cidBytes, idBytes, commitment0Bytes, RBytes), 64)
  );
}

/** Computes Nano Ed25519-BLAKE2b-512 signature challenge c = BLAKE2b-512(R || Y || msg) mod L. */
export function computeChallenge(
  R: EdPoint,
  groupPublicKey: EdPoint,
  message: Uint8Array
): bigint {
  return hashH2(concatBytes(encodePoint(R), encodePoint(groupPublicKey), message));
}

/** Evaluates polynomial sum_{k=0}^{deg} coeffs[k] * x^k mod L via Horner's method. */
export function evalPolynomial(coeffs: readonly bigint[], x: bigint): bigint {
  let acc = 0n;
  for (let k = coeffs.length - 1; k >= 0; k--) {
    acc = modL(acc * x + coeffs[k]);
  }
  return acc;
}

/** Computes Lagrange interpolation coefficient lambda_i(0) for participant `id` in `participantIds`. */
export function lagrangeCoefficient(
  id: ParticipantId,
  participantIds: readonly ParticipantId[]
): bigint {
  assertValidParticipantId(id);
  const seen = new Set<number>();
  let found = false;
  for (const pid of participantIds) {
    assertValidParticipantId(pid);
    if (seen.has(pid)) {
      throw new FrostError("DUPLICATE_PARTICIPANT_ID", `Duplicate participant ID ${pid}`);
    }
    seen.add(pid);
    if (pid === id) found = true;
  }
  if (!found) {
    throw new FrostError(
      "PARTICIPANT_NOT_IN_SET",
      `Participant ${id} is not in signing participant set`
    );
  }

  const xi = BigInt(id);
  let num = 1n;
  let den = 1n;
  for (const pid of participantIds) {
    if (pid === id) continue;
    const xj = BigInt(pid);
    num = modL(num * xj);
    den = modL(den * (xj - xi));
  }
  return modL(num * modInverse(den));
}

/** Decodes one participant's signing commitments, attributing malformed points to that participant. */
export function decodeSigningCommitments(c: SigningCommitments): { D: EdPoint; E: EdPoint } {
  try {
    return { D: decodePointStrict(c.hiding), E: decodePointStrict(c.binding) };
  } catch (err) {
    throw new FrostBlameError(
      c.id,
      "INVALID_COMMITMENT",
      `Invalid signing commitment: ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

/**
 * Canonically encodes and sorts signing commitments by ascending participant ID.
 * Validates uniqueness, participant IDs, and strict canonical prime-order points.
 */
export function encodeCommitmentList(commitments: readonly SigningCommitments[]): Uint8Array {
  if (commitments.length === 0) {
    throw new FrostError("EMPTY_COMMITMENTS", "Commitment list must not be empty");
  }
  const sorted = [...commitments].sort((a, b) => a.id - b.id);
  const seen = new Set<number>();
  const parts: Uint8Array[] = [];

  for (const c of sorted) {
    assertValidParticipantId(c.id);
    if (seen.has(c.id)) {
      throw new FrostError("DUPLICATE_COMMITMENT", `Duplicate commitment from participant ${c.id}`);
    }
    seen.add(c.id);
    const { D, E } = decodeSigningCommitments(c);
    parts.push(scalarToLeBytes(BigInt(c.id)), encodePoint(D), encodePoint(E));
  }

  return concatBytes(...parts);
}

/**
 * Computes RFC 9591 binding factors rho_i for each participant in the commitment list.
 * Returns Map<participantId, rho_i>.
 */
export function computeBindingFactors(
  groupPublicKey: EdPoint,
  commitments: readonly SigningCommitments[],
  message: Uint8Array
): Map<ParticipantId, bigint> {
  const encodedCommitments = encodeCommitmentList(commitments);
  const msgHash = hashH4(message);
  const comHash = hashH5(encodedCommitments);
  const rhoPrefix = concatBytes(encodePoint(groupPublicKey), msgHash, comHash);

  const factors = new Map<ParticipantId, bigint>();
  const sorted = [...commitments].sort((a, b) => a.id - b.id);
  for (const c of sorted) {
    const rho = hashH1(concatBytes(rhoPrefix, scalarToLeBytes(BigInt(c.id))));
    factors.set(c.id, rho);
  }
  return factors;
}

/** Computes aggregated group commitment R = sum_i (D_i + [rho_i]E_i). */
export function computeGroupCommitment(
  commitments: readonly SigningCommitments[],
  bindingFactors: ReadonlyMap<ParticipantId, bigint>
): EdPoint {
  let R = IDENTITY;
  for (const c of commitments) {
    const rho = bindingFactors.get(c.id);
    if (rho === undefined) {
      throw new FrostError(
        "MISSING_BINDING_FACTOR",
        `Missing binding factor for participant ${c.id}`
      );
    }
    const { D, E } = decodeSigningCommitments(c);
    R = R.add(D).add(scalarMul(E, rho));
  }
  if (R.is0()) {
    throw new FrostError("IDENTITY_COMMITMENT", "Group commitment R resolved to identity");
  }
  return R;
}

/**
 * Verifies a standard 64-byte Nano Ed25519-BLAKE2b-512 signature (R || z)
 * against a 32-byte public key hex and message bytes.
 */
export function verifyNanoSignature(
  publicKeyHex: string,
  signatureHex: string,
  message: Uint8Array
): boolean {
  try {
    if (typeof signatureHex !== "string" || !HEX128_RE.test(signatureHex)) {
      return false;
    }
    const Y = decodePointStrict(publicKeyHex);
    const sigBytes = hexToBytes(signatureHex);
    const R = decodePointStrict(sigBytes.subarray(0, 32));
    const z = leBytesToScalar(sigBytes.subarray(32, 64));
    const c = computeChallenge(R, Y, message);
    const lhs = scalarMulBase(z);
    const rhs = R.add(scalarMul(Y, c));
    return lhs.equals(rhs);
  } catch {
    return false;
  }
}

/** Utility: copies a Uint8Array defensively. */
export function copyBytes(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(bytes);
}

/** Utility: converts lowercase/uppercase hex string to bytes (exposed for internal modules). */
export { blake2b, bytesToHex, hexToBytes };
