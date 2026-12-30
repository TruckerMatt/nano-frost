// Core types and errors for FROST-ED25519-BLAKE2B-NANO-v1 (RFC 9591 signing; DKG from the FROST paper).

/** Non-zero participant identifier in [1, 255]. */
export type ParticipantId = number;

/** Canonical lowercase hex string (fixed length enforced at runtime). */
export type HexString = string;

/** Supported FROST ciphersuite identifier. */
export const CIPHERSUITE = "FROST-ED25519-BLAKE2B-NANO-v1" as const;
export type Ciphersuite = typeof CIPHERSUITE;

/** Base error for all nano-frost failures. */
export class FrostError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "FrostError";
    this.code = code;
  }
}

/**
 * Error attributing a protocol violation (invalid PoK, invalid VSS share,
 * invalid commitment, or invalid signature share) to a specific participant.
 */
export class FrostBlameError extends FrostError {
  public readonly culpritId: ParticipantId;

  constructor(culpritId: ParticipantId, code: string, message: string) {
    super(code, `Participant ${culpritId}: ${message}`);
    this.name = "FrostBlameError";
    this.culpritId = culpritId;
  }
}

/** Secret scalar wrapper that redacts itself in JSON serialization and util.inspect. */
export class SecretShareValue {
  #bytes: Uint8Array;
  #zeroed = false;

  constructor(bytes: Uint8Array) {
    if (bytes.length !== 32) {
      throw new FrostError("INVALID_SCALAR_LENGTH", "Secret share must be 32 bytes");
    }
    this.#bytes = new Uint8Array(bytes);
  }

  /** Returns a defensive copy of the 32-byte little-endian scalar. */
  toBytes(): Uint8Array {
    if (this.#zeroed) {
      throw new FrostError("SECRET_ZEROED", "Secret share has been zeroed");
    }
    return new Uint8Array(this.#bytes);
  }

  /** Exports raw lowercase hex explicitly when the caller chooses to persist/export. */
  exportHex(): string {
    const b = this.toBytes();
    let out = "";
    for (let i = 0; i < b.length; i++) {
      out += b[i].toString(16).padStart(2, "0");
    }
    b.fill(0);
    return out;
  }

  /** Zeroes the internal buffer in-place. */
  zeroize(): void {
    this.#bytes.fill(0);
    this.#zeroed = true;
  }

  toJSON(): string {
    return "[REDACTED]";
  }

  toString(): string {
    return "SecretShareValue([REDACTED])";
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return "SecretShareValue([REDACTED])";
  }
}

/** Long-term participant key package produced by Dealer or Pedersen DKG. */
export interface KeyPackage {
  readonly ciphersuite: Ciphersuite;
  readonly id: ParticipantId;
  readonly threshold: number;
  readonly maxSigners: number;
  readonly signingShare: SecretShareValue;
  /** Participant's public verification share Y_i = [s_i]B (32B compressed hex). */
  readonly verifyingShare: HexString;
  /** Aggregated group public key Y (32B compressed hex). */
  readonly groupPublicKey: HexString;
  /** Nano address encoded from groupPublicKey (`nano_...`). */
  readonly groupAddress: string;
}

/** Serializable representation of KeyPackage for explicit encrypted export. */
export interface ExportedKeyPackage {
  ciphersuite: Ciphersuite;
  id: ParticipantId;
  threshold: number;
  maxSigners: number;
  signingShareHex: HexString;
  verifyingShare: HexString;
  groupPublicKey: HexString;
  groupAddress: string;
}

/**
 * SECRET. Unconfirmed key, exported so a ceremony can be resumed after a crash. Not a finished key:
 * it names no address on purpose, and nothing derived from it may be funded before confirmGroupKey().
 */
export interface ExportedPendingKey {
  readonly format: "nano-frost-pending-key";
  readonly v: 1;
  readonly status: "UNCONFIRMED-DO-NOT-FUND";
  readonly ceremonyId: string;
  readonly transcriptDigest: HexString;
  readonly id: ParticipantId;
  readonly threshold: number;
  readonly maxSigners: number;
  readonly signingShareHex: HexString;
  readonly vssCommitment: readonly HexString[];
  /** Detects storage damage. */
  readonly checksum: HexString;
}

/** Public-only verification material shared with coordinators and auditors. */
export interface PublicKeyPackage {
  readonly ciphersuite: Ciphersuite;
  readonly threshold: number;
  readonly maxSigners: number;
  /** Map of participantId (as string key) -> compressed Y_i hex (32B). */
  readonly verifyingShares: Record<string, HexString>;
  /** Aggregated group public key Y (32B compressed hex). */
  readonly groupPublicKey: HexString;
  /** Nano address encoded from groupPublicKey (`nano_...`). */
  readonly groupAddress: string;
  /**
   * Group VSS commitments [a_0]B .. [a_{t-1}]B (32B compressed hex each). C_0 is the group key and
   * Y_i = sum_k [i^k] C_k. Always produced since v0.2.0; absent only in packages stored by v0.1.0.
   */
  readonly vssCommitment?: readonly HexString[];
}

/** Round 1 broadcast package from a participant in Pedersen DKG. */
export interface DkgRound1Package {
  readonly id: ParticipantId;
  readonly threshold: number;
  readonly maxSigners: number;
  /** Feldman VSS commitments C_{j,0} .. C_{j,t-1} (32B compressed hex each). */
  readonly commitments: readonly HexString[];
  /** Schnorr proof of knowledge of constant term a_{j,0}: R_j (32B hex) and z_j (32B hex). */
  readonly proofOfKnowledge: {
    readonly R: HexString;
    readonly z: HexString;
  };
}

/** Private state retained by a participant between DKG Round 1 and Round 2. */
export interface DkgRound1SecretPackage {
  readonly ceremonyId: string;
  readonly id: ParticipantId;
  readonly threshold: number;
  readonly maxSigners: number;
  readonly round1Package: DkgRound1Package;
  /** Secret polynomial coefficients a_0 .. a_{t-1} wrapped to prevent accidental leakage. */
  readonly coefficients: readonly SecretShareValue[];
  /** Zeroes all secret polynomial coefficients. */
  zeroize(): void;
  toJSON(): string;
}

/** Private point-to-point share sent from participant `from` to `to` in DKG Round 2. */
export interface DkgRound2SharePackage {
  readonly from: ParticipantId;
  readonly to: ParticipantId;
  /** Secret evaluation f_from(to) mod L (32B LE hex). Send ONLY over an encrypted channel! */
  readonly share: HexString;
}

/** Private state retained by a participant between DKG Round 2 and Finalize. */
export interface DkgRound2SecretPackage {
  readonly ceremonyId: string;
  readonly id: ParticipantId;
  readonly threshold: number;
  readonly maxSigners: number;
  /** Own self-share f_i(i) mod L. */
  readonly ownShare: SecretShareValue;
  /** Own public Round 1 package. */
  readonly ownRound1Package: DkgRound1Package;
  zeroize(): void;
  toJSON(): string;
}

/** Public signing commitments broadcast in Signing Round 1. */
export interface SigningCommitments {
  readonly id: ParticipantId;
  /** Hiding commitment D_i = [d_i]B (32B compressed hex). */
  readonly hiding: HexString;
  /** Binding commitment E_i = [e_i]B (32B compressed hex). */
  readonly binding: HexString;
}

/** Partial signature share sent in Signing Round 2. */
export interface SignatureShare {
  readonly id: ParticipantId;
  /** Partial scalar response z_i (32B LE hex). */
  readonly share: HexString;
}

/** Aggregated standard Ed25519-BLAKE2b-512 signature (64B hex: R || z). */
export interface FrostSignature {
  readonly R: HexString;
  readonly z: HexString;
  /** Concatenated 64-byte lowercase hex signature (R || z). */
  readonly signature: HexString;
}

/** Unsigned Nano state block fields (matching Nano RPC & nanocurrency-web). */
export interface UnsignedNanoStateBlock {
  readonly type: "state";
  readonly account: string;
  readonly previous: string;
  readonly representative: string;
  readonly balance: string;
  readonly link: string;
}

/** Prepared Nano state block ready for FROST signing. */
export interface PreparedNanoStateBlock {
  readonly block: UnsignedNanoStateBlock;
  /** Canonical 32-byte uppercase hex state block hash (what Ed25519 signs). */
  readonly hash: string;
  /** 32-byte raw hash bytes for passing directly to signRound2 / aggregateSignatures. */
  readonly message: Uint8Array;
  readonly work?: string;
}

/** Standard signed Nano state block ready for L1 `process` RPC broadcast. */
export interface SignedNanoStateBlock extends UnsignedNanoStateBlock {
  readonly hash: string;
  readonly signature: string;
  readonly work?: string;
}

/** X25519 encrypted envelope for DKG Round 2 private shares. */
export interface EncryptedPeerEnvelope {
  readonly v: 1;
  readonly ceremonyId: string;
  readonly from: ParticipantId;
  readonly to: ParticipantId;
  /** Sender X25519 public key (SPKI DER base64). Use a fresh key per ceremony for forward secrecy. */
  readonly senderPubKey: string;
  /** 12-byte random AES-256-GCM IV (base64). */
  readonly iv: string;
  /** 16-byte GCM authentication tag (base64). */
  readonly tag: string;
  /** Ciphertext (base64). */
  readonly ciphertext: string;
}

/** Ceremony message signed with the sender's pinned Ed25519 identity key. */
export interface SignedCeremonyMessage {
  readonly v: 1;
  readonly ceremonyId: string;
  readonly from: ParticipantId;
  readonly kind: string;
  readonly payload: string;
  /** Ed25519 signature (base64) over ceremonyId, from, kind, and payload. */
  readonly signature: string;
}

/** Output of trustedDealerKeygen(). */
export interface DealerKeygenResult {
  readonly keyPackages: Record<string, KeyPackage>;
  readonly publicKeyPackage: PublicKeyPackage;
}
