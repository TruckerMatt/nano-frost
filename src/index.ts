// Public API for nano-frost (FROST-ED25519-BLAKE2B-NANO-v1).

export {
  CIPHERSUITE,
  FrostBlameError,
  FrostError,
  SecretShareValue,
  type Ciphersuite,
  type DealerKeygenResult,
  type DkgRound1Package,
  type DkgRound1SecretPackage,
  type DkgRound2SecretPackage,
  type DkgRound2SharePackage,
  type EncryptedPeerEnvelope,
  type ExportedKeyPackage,
  type FrostSignature,
  type HexString,
  type KeyPackage,
  type ParticipantId,
  type PreparedNanoStateBlock,
  type PublicKeyPackage,
  type SignatureShare,
  type SignedNanoStateBlock,
  type SigningCommitments,
  type UnsignedNanoStateBlock,
} from "./types.js";

export {
  BASE,
  CURVE_ORDER,
  FIELD_PRIME,
  IDENTITY,
  computeBindingFactors,
  computeChallenge,
  computeGroupCommitment,
  decodePointStrict,
  encodeCommitmentList,
  encodePoint,
  encodePointHex,
  evalPolynomial,
  hashDkgPok,
  hashH1,
  hashH2,
  hashH3,
  hashH4,
  hashH5,
  hexToNonZeroScalar,
  hexToScalar,
  lagrangeCoefficient,
  leBytesToScalar,
  modInverse,
  modL,
  randomScalar,
  scalarMul,
  scalarMulBase,
  scalarToHex,
  scalarToLeBytes,
  verifyNanoSignature,
} from "./math.js";

export {
  dkgFinalize,
  dkgRound1,
  dkgRound2,
  exportKeyPackage,
  importKeyPackage,
  trustedDealerKeygen,
  verifyDkgProofOfKnowledge,
} from "./dkg.js";

export {
  FrostSigningNonces,
  aggregateSignatures,
  signRound1,
  signRound2,
} from "./signing.js";

export {
  finalizeNanoStateBlock,
  prepareNanoStateBlock,
  verifySignedNanoStateBlock,
  type PrepareNanoStateBlockInput,
} from "./nano-block.js";

export {
  createCeremonyRelay,
  decryptPeerMessage,
  encryptPeerMessage,
  generatePeerEncryptionKeypair,
  type CeremonyRelayHandle,
  type CeremonyRelayOptions,
  type PeerEncryptionKeypair,
} from "./ceremony-relay.js";

export {
  blake2b,
  bytesToHex,
  computeStateBlockHash,
  hexToBytes,
  nanoAddressToPublicKey,
  publicKeyToNanoAddress,
} from "./blake2b.js";
