// Long-term Ed25519 identity keys and signed ceremony messages.
//
// The relay is untrusted: the `from` it stamps on a broadcast proves nothing. Every broadcast that
// matters (DKG Round 1, key confirmations, signing commitments) is signed with an identity key that
// the other participants pinned out-of-band. These keys are ordinary Ed25519 (SHA-512) keys and are
// unrelated to the Nano group key.

import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import { assertValidCeremonyId, decodeStrictBase64, lengthPrefixedParts } from "./encoding.js";
import { assertValidParticipantId } from "./math.js";
import {
  FrostError,
  type DkgRound1Package,
  type ParticipantId,
  type SignedCeremonyMessage,
} from "./types.js";

const SIGNATURE_CONTEXT = "nano-frost:signed-message:v1";
const KIND_RE = /^[a-z0-9-]{1,64}$/;
const KIND_DKG_ROUND1 = "dkg-round1";

export interface IdentityKeypair {
  /** Ed25519 public key encoded as SPKI DER base64. Share it out-of-band so peers can pin it. */
  publicKey: string;
  /** Ed25519 private key encoded as PKCS8 DER base64. */
  privateKey: string;
}

/** Generates a long-term Ed25519 identity keypair for signing ceremony messages. */
export function generateIdentityKeypair(): IdentityKeypair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKey: publicKey.export({ type: "spki", format: "der" }).toString("base64"),
    privateKey: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
  };
}

/** Returns a fresh 128-bit ceremony ID that is also a valid relay room name. Never reuse one. */
export function generateCeremonyId(): string {
  return randomBytes(16).toString("hex");
}

function parseIdentityKey(base64: string, type: "private" | "public"): KeyObject {
  const buf = decodeStrictBase64(base64, `identity ${type} key`);
  let key: KeyObject;
  try {
    key =
      type === "private"
        ? createPrivateKey({ key: buf, format: "der", type: "pkcs8" })
        : createPublicKey({ key: buf, format: "der", type: "spki" });
  } catch {
    throw new FrostError("INVALID_IDENTITY_KEY", `Malformed Ed25519 identity ${type} key`);
  } finally {
    if (type === "private") buf.fill(0);
  }
  if (key.asymmetricKeyType !== "ed25519") {
    throw new FrostError("INVALID_IDENTITY_KEY", `Expected an ed25519 key, got ${key.asymmetricKeyType}`);
  }
  return key;
}

/** Throws unless the value is a well-formed Ed25519 identity public key. */
export function assertIdentityPublicKey(publicKey: string): void {
  parseIdentityKey(publicKey, "public");
}

function signedBytes(ceremonyId: string, from: ParticipantId, kind: string, payload: string): Buffer {
  return lengthPrefixedParts(SIGNATURE_CONTEXT, ceremonyId, from, kind, payload);
}

/** Signs a ceremony message, binding ceremony ID, sender, message kind, and payload. */
export function signCeremonyMessage(params: {
  ceremonyId: string;
  from: ParticipantId;
  /** Message type, e.g. "sign-commitments". Receivers must check it. */
  kind: string;
  payload: string;
  identityPrivateKey: string;
}): SignedCeremonyMessage {
  const { ceremonyId, from, kind, payload, identityPrivateKey } = params;
  assertValidCeremonyId(ceremonyId);
  assertValidParticipantId(from);
  if (typeof kind !== "string" || !KIND_RE.test(kind)) {
    throw new FrostError("INVALID_MESSAGE_KIND", "kind must be 1-64 lowercase letters, digits, or hyphens");
  }
  if (typeof payload !== "string") {
    throw new FrostError("INVALID_SIGNED_MESSAGE", "payload must be a string");
  }
  const key = parseIdentityKey(identityPrivateKey, "private");
  return {
    v: 1,
    ceremonyId,
    from,
    kind,
    payload,
    signature: sign(null, signedBytes(ceremonyId, from, kind, payload), key).toString("base64"),
  };
}

/** Verifies a signed ceremony message against a pinned identity key and returns its payload. */
export function verifyCeremonyMessage(params: {
  message: SignedCeremonyMessage;
  expectedCeremonyId: string;
  expectedFrom: ParticipantId;
  expectedKind: string;
  /** The sender's identity key, obtained out-of-band and never from the relay. */
  identityPublicKey: string;
}): string {
  const { message, expectedCeremonyId, expectedFrom, expectedKind, identityPublicKey } = params;
  assertValidCeremonyId(expectedCeremonyId);
  assertValidParticipantId(expectedFrom);
  if (!message || typeof message !== "object" || message.v !== 1 || typeof message.payload !== "string") {
    throw new FrostError("INVALID_SIGNED_MESSAGE", "Malformed signed ceremony message");
  }
  if (
    message.ceremonyId !== expectedCeremonyId ||
    message.from !== expectedFrom ||
    message.kind !== expectedKind
  ) {
    throw new FrostError(
      "SIGNED_MESSAGE_MISMATCH",
      "Signed message does not match the expected ceremony, sender, or kind"
    );
  }
  const payload = message.payload;
  const signature = decodeStrictBase64(message.signature, "signature");
  const key = parseIdentityKey(identityPublicKey, "public");
  if (!verify(null, signedBytes(expectedCeremonyId, expectedFrom, expectedKind, payload), key, signature)) {
    throw new FrostError(
      "INVALID_IDENTITY_SIGNATURE",
      `Message claiming to be from participant ${expectedFrom} has an invalid identity signature`
    );
  }
  return payload;
}

/**
 * Wraps a DKG Round 1 package and this ceremony's fresh X25519 public key in one signed broadcast,
 * so peers can encrypt shares to an ephemeral key that is still authenticated by the pinned identity.
 */
export function createDkgRound1Message(params: {
  ceremonyId: string;
  round1Package: DkgRound1Package;
  /** From generatePeerEncryptionKeypair(), generated for this ceremony only. */
  encryptionPublicKey: string;
  identityPrivateKey: string;
}): SignedCeremonyMessage {
  const { ceremonyId, round1Package, encryptionPublicKey, identityPrivateKey } = params;
  return signCeremonyMessage({
    ceremonyId,
    from: round1Package.id,
    kind: KIND_DKG_ROUND1,
    payload: JSON.stringify({ round1Package, encryptionPublicKey }),
    identityPrivateKey,
  });
}

/** Verifies and opens a peer's signed Round 1 broadcast. */
export function openDkgRound1Message(params: {
  message: SignedCeremonyMessage;
  expectedCeremonyId: string;
  expectedFrom: ParticipantId;
  identityPublicKey: string;
}): { round1Package: DkgRound1Package; encryptionPublicKey: string } {
  const payload = verifyCeremonyMessage({ ...params, expectedKind: KIND_DKG_ROUND1 });
  let parsed: { round1Package?: DkgRound1Package; encryptionPublicKey?: unknown } | null;
  try {
    parsed = JSON.parse(payload);
  } catch {
    parsed = null;
  }
  const round1Package = parsed?.round1Package;
  const encryptionPublicKey = parsed?.encryptionPublicKey;
  if (
    !round1Package ||
    typeof round1Package !== "object" ||
    round1Package.id !== params.expectedFrom ||
    typeof encryptionPublicKey !== "string"
  ) {
    throw new FrostError(
      "INVALID_SIGNED_MESSAGE",
      `Round 1 message from participant ${params.expectedFrom} has a malformed or mismatched payload`
    );
  }
  return { round1Package, encryptionPublicKey };
}
