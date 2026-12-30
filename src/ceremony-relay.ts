// Encrypted X25519 peer-to-peer share envelopes and hardened local WebSocket ceremony relay.

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
  type KeyObject,
} from "node:crypto";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { WebSocket, WebSocketServer, type RawData } from "ws";
import { assertValidParticipantId } from "./math.js";
import {
  FrostError,
  type EncryptedPeerEnvelope,
  type ParticipantId,
} from "./types.js";

const ZERO32 = Buffer.alloc(32);
const ROOM_ID_RE = /^[a-zA-Z0-9_-]{4,64}$/;
const STRICT_B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const MAX_CEREMONY_ID_LEN = 128;

export interface PeerEncryptionKeypair {
  /** X25519 public key encoded as SPKI DER base64. */
  publicKey: string;
  /** X25519 private key encoded as PKCS8 DER base64. */
  privateKey: string;
}

/** Generates a fresh X25519 keypair for encrypting DKG Round 2 private shares. */
export function generatePeerEncryptionKeypair(): PeerEncryptionKeypair {
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  return {
    publicKey: publicKey.export({ type: "spki", format: "der" }).toString("base64"),
    privateKey: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
  };
}

function assertValidCeremonyId(ceremonyId: string): void {
  if (
    typeof ceremonyId !== "string" ||
    ceremonyId.length === 0 ||
    ceremonyId.length > MAX_CEREMONY_ID_LEN
  ) {
    throw new FrostError(
      "INVALID_CEREMONY_ID",
      `ceremonyId must be a non-empty string up to ${MAX_CEREMONY_ID_LEN} characters`
    );
  }
}

function decodeStrictBase64(value: unknown, field: string, allowEmpty = false): Buffer {
  if (typeof value !== "string" || !STRICT_B64_RE.test(value)) {
    throw new FrostError("INVALID_ENVELOPE", `Field ${field} must be valid canonical base64`);
  }
  const buf = Buffer.from(value, "base64");
  if (buf.toString("base64") !== value) {
    throw new FrostError("INVALID_ENVELOPE", `Field ${field} must use canonical base64 padding bits`);
  }
  if (!allowEmpty && buf.length === 0) {
    throw new FrostError("INVALID_ENVELOPE", `Field ${field} must not be empty`);
  }
  return buf;
}

function lengthPrefixedParts(...parts: (string | number)[]): Buffer {
  const chunks: Buffer[] = [];
  for (const part of parts) {
    const b = Buffer.from(String(part), "utf8");
    const len = Buffer.alloc(4);
    len.writeUInt32BE(b.length, 0);
    chunks.push(len, b);
  }
  return Buffer.concat(chunks);
}

function deriveEnvelopeKey(
  sharedSecret: Buffer,
  ceremonyId: string,
  from: ParticipantId,
  to: ParticipantId,
  senderPubKey: string,
  recipientPubKey: string
): Buffer {
  const salt = createHash("sha256").update(ceremonyId, "utf8").digest();
  const info = Buffer.concat([
    Buffer.from("nano-frost:dkg-r2:v1:", "utf8"),
    lengthPrefixedParts(ceremonyId, from, to, senderPubKey, recipientPubKey),
  ]);
  return Buffer.from(hkdfSync("sha256", sharedSecret, salt, info, 32));
}

function buildAad(
  ceremonyId: string,
  from: ParticipantId,
  to: ParticipantId,
  senderPubKey: string,
  recipientPubKey: string
): Buffer {
  return lengthPrefixedParts("v1", ceremonyId, from, to, senderPubKey, recipientPubKey);
}

function isAllZero(buf: Buffer): boolean {
  return buf.length === 32 && buf.equals(ZERO32);
}

function parseX25519PrivateKey(base64: string): KeyObject {
  const buf = decodeStrictBase64(base64, "privateKey");
  let key: KeyObject;
  try {
    key = createPrivateKey({ key: buf, format: "der", type: "pkcs8" });
  } catch (err) {
    throw new FrostError(
      "INVALID_X25519_KEY",
      `Invalid X25519 private key: ${err instanceof Error ? err.message : String(err)}`
    );
  } finally {
    buf.fill(0);
  }
  if (key.asymmetricKeyType !== "x25519") {
    throw new FrostError("INVALID_X25519_KEY", `Expected x25519 private key, got ${key.asymmetricKeyType}`);
  }
  return key;
}

function parseX25519PublicKey(base64: string): KeyObject {
  const buf = decodeStrictBase64(base64, "publicKey");
  let key: KeyObject;
  try {
    key = createPublicKey({ key: buf, format: "der", type: "spki" });
  } catch (err) {
    throw new FrostError(
      "INVALID_X25519_KEY",
      `Invalid X25519 public key: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  if (key.asymmetricKeyType !== "x25519") {
    throw new FrostError("INVALID_X25519_KEY", `Expected x25519 public key, got ${key.asymmetricKeyType}`);
  }
  return key;
}

function deriveX25519Shared(privateKey: KeyObject, publicKey: KeyObject): Buffer {
  let shared: Buffer;
  try {
    shared = diffieHellman({ privateKey, publicKey });
  } catch (err) {
    throw new FrostError(
      "INVALID_SHARED_SECRET",
      `Rejected X25519 key agreement (zero or invalid peer key): ${err instanceof Error ? err.message : String(err)}`
    );
  }
  if (shared.length !== 32 || isAllZero(shared)) {
    shared.fill(0);
    throw new FrostError("INVALID_SHARED_SECRET", "Rejected non-contributory X25519 shared secret");
  }
  return shared;
}

/**
 * Encrypts a private DKG Round 2 share (or ceremony message) using
 * X25519 + HKDF-SHA256 + AES-256-GCM bound to ceremonyId, direction, and both keys.
 */
export function encryptPeerMessage(params: {
  ceremonyId: string;
  from: ParticipantId;
  to: ParticipantId;
  senderKeypair: PeerEncryptionKeypair;
  recipientPubKey: string;
  plaintext: string | Uint8Array;
}): EncryptedPeerEnvelope {
  const { ceremonyId, from, to, senderKeypair, recipientPubKey, plaintext } = params;
  assertValidCeremonyId(ceremonyId);
  assertValidParticipantId(from);
  assertValidParticipantId(to);
  if (from === to) {
    throw new FrostError("INVALID_RECIPIENT", "Cannot encrypt peer message to self");
  }

  const privObj = parseX25519PrivateKey(senderKeypair.privateKey);
  const pubObj = parseX25519PublicKey(recipientPubKey);
  const senderPubCanonical = createPublicKey(privObj)
    .export({ type: "spki", format: "der" })
    .toString("base64");
  const recipientPubCanonical = pubObj
    .export({ type: "spki", format: "der" })
    .toString("base64");

  const shared = deriveX25519Shared(privObj, pubObj);
  let ptBuf: Buffer | undefined;
  let aesKey: Buffer | undefined;
  try {
    ptBuf =
      typeof plaintext === "string"
        ? Buffer.from(plaintext, "utf8")
        : Buffer.from(plaintext);
    aesKey = deriveEnvelopeKey(
      shared,
      ceremonyId,
      from,
      to,
      senderPubCanonical,
      recipientPubCanonical
    );
    const iv = randomBytes(12);
    const aad = buildAad(ceremonyId, from, to, senderPubCanonical, recipientPubCanonical);
    const cipher = createCipheriv("aes-256-gcm", aesKey, iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(ptBuf), cipher.final()]);
    const tag = cipher.getAuthTag();

    return {
      v: 1,
      ceremonyId,
      from,
      to,
      senderPubKey: senderPubCanonical,
      iv: iv.toString("base64"),
      tag: tag.toString("base64"),
      ciphertext: ciphertext.toString("base64"),
    };
  } finally {
    shared.fill(0);
    ptBuf?.fill(0);
    aesKey?.fill(0);
  }
}

/**
 * Decrypts and authenticates an EncryptedPeerEnvelope.
 * Strictly binds ceremonyId, from, to, recipient key, and pinned expectedSenderPubKey.
 * Omitting expectedSenderPubKey requires explicitly setting allowUnpinnedSender: true.
 */
export function decryptPeerMessage(params: {
  expectedCeremonyId: string;
  expectedFrom: ParticipantId;
  expectedTo: ParticipantId;
  expectedSenderPubKey?: string;
  allowUnpinnedSender?: boolean;
  recipientPrivateKey: string;
  envelope: EncryptedPeerEnvelope;
}): string {
  const {
    expectedCeremonyId,
    expectedFrom,
    expectedTo,
    expectedSenderPubKey,
    allowUnpinnedSender = false,
    recipientPrivateKey,
    envelope,
  } = params;

  assertValidCeremonyId(expectedCeremonyId);
  assertValidParticipantId(expectedFrom);
  assertValidParticipantId(expectedTo);

  if (!expectedSenderPubKey && !allowUnpinnedSender) {
    throw new FrostError(
      "SENDER_KEY_REQUIRED",
      "expectedSenderPubKey is required to prevent sender spoofing (or set allowUnpinnedSender: true)"
    );
  }

  if (!envelope || typeof envelope !== "object" || envelope.v !== 1) {
    throw new FrostError("INVALID_ENVELOPE", "Unsupported or malformed envelope version");
  }
  if (envelope.ceremonyId !== expectedCeremonyId) {
    throw new FrostError("CEREMONY_MISMATCH", "Envelope ceremonyId does not match expected ceremony");
  }
  if (envelope.from !== expectedFrom || envelope.to !== expectedTo) {
    throw new FrostError("PARTICIPANT_MISMATCH", "Envelope sender/recipient does not match expected values");
  }
  if (typeof envelope.senderPubKey !== "string") {
    throw new FrostError("INVALID_ENVELOPE", "Envelope senderPubKey must be a string");
  }
  if (expectedSenderPubKey !== undefined && envelope.senderPubKey !== expectedSenderPubKey) {
    throw new FrostError("SENDER_KEY_MISMATCH", "Envelope senderPubKey does not match pinned peer key");
  }

  const iv = decodeStrictBase64(envelope.iv, "iv");
  const tag = decodeStrictBase64(envelope.tag, "tag");
  const ciphertext = decodeStrictBase64(envelope.ciphertext, "ciphertext", true);
  if (iv.length !== 12 || tag.length !== 16) {
    throw new FrostError("INVALID_ENVELOPE", "Invalid AES-GCM IV or tag length");
  }

  const privObj = parseX25519PrivateKey(recipientPrivateKey);
  const pubObj = parseX25519PublicKey(envelope.senderPubKey);
  const senderPubCanonical = pubObj
    .export({ type: "spki", format: "der" })
    .toString("base64");
  const recipientPubCanonical = createPublicKey(privObj)
    .export({ type: "spki", format: "der" })
    .toString("base64");
  if (expectedSenderPubKey !== undefined) {
    const expectedCanonical = parseX25519PublicKey(expectedSenderPubKey)
      .export({ type: "spki", format: "der" })
      .toString("base64");
    if (senderPubCanonical !== expectedCanonical) {
      throw new FrostError("SENDER_KEY_MISMATCH", "Envelope senderPubKey does not match pinned peer key");
    }
  }

  const shared = deriveX25519Shared(privObj, pubObj);
  let aesKey: Buffer | undefined;
  let ptUpdate: Buffer | undefined;
  let ptFinal: Buffer | undefined;
  let pt: Buffer | undefined;
  try {
    aesKey = deriveEnvelopeKey(
      shared,
      envelope.ceremonyId,
      envelope.from,
      envelope.to,
      senderPubCanonical,
      recipientPubCanonical
    );
    const aad = buildAad(
      envelope.ceremonyId,
      envelope.from,
      envelope.to,
      senderPubCanonical,
      recipientPubCanonical
    );
    const decipher = createDecipheriv("aes-256-gcm", aesKey, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    ptUpdate = decipher.update(ciphertext);
    ptFinal = decipher.final();
    pt = Buffer.concat([ptUpdate, ptFinal]);
    return pt.toString("utf8");
  } catch (err) {
    if (err instanceof FrostError) throw err;
    throw new FrostError(
      "DECRYPTION_FAILED",
      `Envelope authentication/decryption failed: ${err instanceof Error ? err.message : String(err)}`
    );
  } finally {
    shared.fill(0);
    aesKey?.fill(0);
    ptUpdate?.fill(0);
    ptFinal?.fill(0);
    pt?.fill(0);
  }
}

export interface CeremonyRelayOptions {
  /** Listening interface (defaults to loopback 127.0.0.1). */
  host?: string;
  /** Listening port (0 = ephemeral). */
  port?: number;
  /** Allow non-loopback bind/Host headers (defaults to false). */
  allowNonLoopback?: boolean;
  /** Optional explicit Origin allowlist (required for browser Origins when allowNonLoopback is true). */
  allowedOrigins?: readonly string[];
  /** Optional shared bearer token required on upgrade (?token=... or Authorization: Bearer ...). */
  authToken?: string;
  /** Max WebSocket message size in bytes (default 32 KiB). */
  maxPayloadBytes?: number;
  /** Max outbound buffered bytes per socket before closing slow consumer (default 256 KiB). */
  maxBufferedBytes?: number;
  /** Max concurrent sockets per client IP (default 10). */
  maxConnectionsPerIp?: number;
  /** Max concurrent ceremony rooms (default 64). */
  maxRooms?: number;
  /** Max participants per room (default 16). */
  maxRoomParticipants?: number;
  /** Token bucket refill rate (messages/sec, default 30). */
  maxMessagesPerSec?: number;
  /** Token bucket burst capacity (default 60). */
  burstLimit?: number;
  /** Ping/pong heartbeat interval in ms to reap dead connections (default 30_000). */
  heartbeatIntervalMs?: number;
}

export interface CeremonyRelayHandle {
  readonly url: string;
  readonly port: number;
  readonly host: string;
  close(): Promise<void>;
}

function assertPositiveInt(value: number, name: string): number {
  if (!Number.isInteger(value) || value < 1) {
    throw new FrostError("INVALID_OPTION", `${name} must be a positive integer, got ${String(value)}`);
  }
  return value;
}

function isLoopbackHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
}

function normalizeClientIp(remoteAddress: string | undefined): string {
  const raw = (remoteAddress ?? "unknown").trim().toLowerCase();
  if (raw.startsWith("::ffff:")) {
    return raw.slice(7);
  }
  if (raw === "::1" || raw === "[::1]") {
    return "127.0.0.1";
  }
  return raw;
}

function isValidLoopbackHostHeader(hostHeader: string | undefined): boolean {
  if (!hostHeader || /[\s/?#@]/.test(hostHeader)) return false;
  try {
    const parsed = new URL(`http://${hostHeader}`);
    if (
      parsed.pathname !== "/" ||
      parsed.search !== "" ||
      parsed.hash !== "" ||
      parsed.username !== "" ||
      parsed.password !== ""
    ) {
      return false;
    }
    return isLoopbackHostname(parsed.hostname);
  } catch {
    return false;
  }
}

function isAllowedOrigin(
  origin: string | undefined,
  allowNonLoopback: boolean,
  allowedOrigins?: readonly string[]
): boolean {
  if (origin === undefined) return true; // Non-browser CLI/Node clients omit Origin.
  if (allowedOrigins !== undefined) {
    return allowedOrigins.includes(origin);
  }
  if (allowNonLoopback) {
    // Fail closed for browsers when non-loopback unless allowedOrigins is explicitly specified.
    return false;
  }
  try {
    const parsed = new URL(origin);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    return isLoopbackHostname(parsed.hostname);
  } catch {
    return false;
  }
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const ha = createHash("sha256").update(a, "utf8").digest();
  const hb = createHash("sha256").update(b, "utf8").digest();
  return timingSafeEqual(ha, hb);
}

interface RelayClient {
  socket: WebSocket;
  roomId: string;
  participantId: ParticipantId;
  ip: string;
  tokens: number;
  lastRefillMs: number;
  alive: boolean;
  rateLimited: boolean;
}

/**
 * Starts a hardened blind WebSocket ceremony relay for coordinating FROST DKG
 * and signing rounds. The relay only forwards public broadcasts and strictly
 * allowlisted encrypted peer envelopes (it never sees secret shares).
 */
export async function createCeremonyRelay(
  options: CeremonyRelayOptions = {}
): Promise<CeremonyRelayHandle> {
  const rawHost = options.host ?? "127.0.0.1";
  const host =
    rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
  const port = options.port ?? 0;
  const allowNonLoopback = options.allowNonLoopback ?? false;
  const authToken = options.authToken;

  if (authToken !== undefined && authToken.length === 0) {
    throw new FrostError("INVALID_OPTION", "authToken must not be empty");
  }
  if (!allowNonLoopback && !isLoopbackHostname(host)) {
    throw new FrostError(
      "NON_LOOPBACK_REFUSED",
      `Refusing to bind ceremony relay to non-loopback host "${host}" without allowNonLoopback: true`
    );
  }
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new FrostError("INVALID_OPTION", `port must be an integer in [0, 65535], got ${String(port)}`);
  }

  const maxPayloadBytes = assertPositiveInt(options.maxPayloadBytes ?? 32 * 1024, "maxPayloadBytes");
  const maxBufferedBytes = assertPositiveInt(options.maxBufferedBytes ?? 256 * 1024, "maxBufferedBytes");
  const maxConnectionsPerIp = assertPositiveInt(options.maxConnectionsPerIp ?? 10, "maxConnectionsPerIp");
  const maxRooms = assertPositiveInt(options.maxRooms ?? 64, "maxRooms");
  const maxRoomParticipants = assertPositiveInt(options.maxRoomParticipants ?? 16, "maxRoomParticipants");
  const maxMessagesPerSec = assertPositiveInt(options.maxMessagesPerSec ?? 30, "maxMessagesPerSec");
  const burstLimit = assertPositiveInt(options.burstLimit ?? 60, "burstLimit");
  const heartbeatIntervalMs = assertPositiveInt(options.heartbeatIntervalMs ?? 30_000, "heartbeatIntervalMs");

  const rooms = new Map<string, Map<ParticipantId, RelayClient>>();
  const connsByIp = new Map<string, number>();

  const server: Server = createServer((_req, res) => {
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "WebSocket ceremony relay only" }));
  });

  function sendJson(socket: WebSocket, payload: unknown): void {
    if (socket.readyState !== WebSocket.OPEN) return;
    if (socket.bufferedAmount > maxBufferedBytes) {
      socket.terminate();
      return;
    }
    socket.send(JSON.stringify(payload), (err) => {
      if (err) {
        socket.terminate();
      }
    });
  }

  function decrementIp(ip: string): void {
    const count = (connsByIp.get(ip) ?? 1) - 1;
    if (count <= 0) connsByIp.delete(ip);
    else connsByIp.set(ip, count);
  }

  function parseRelayUrl(rawUrl: string): { roomId: string; participantId: ParticipantId; token: string | null } | null {
    if (!rawUrl.startsWith("/") || rawUrl.startsWith("//") || rawUrl.length > 512) {
      return null;
    }
    let parsed: URL;
    try {
      parsed = new URL(rawUrl, "http://127.0.0.1");
    } catch {
      return null;
    }
    const roomsParam = parsed.searchParams.getAll("room");
    const idsParam = parsed.searchParams.getAll("id");
    const tokensParam = parsed.searchParams.getAll("token");
    if (roomsParam.length !== 1 || idsParam.length !== 1 || tokensParam.length > 1) {
      return null;
    }
    const roomId = roomsParam[0];
    const idStr = idsParam[0];
    if (!ROOM_ID_RE.test(roomId) || !/^\d{1,3}$/.test(idStr)) {
      return null;
    }
    const participantId = Number(idStr);
    if (
      !Number.isInteger(participantId) ||
      participantId < 1 ||
      participantId > 255 ||
      String(participantId) !== idStr
    ) {
      return null;
    }
    return {
      roomId,
      participantId: participantId as ParticipantId,
      token: tokensParam[0] ?? null,
    };
  }

  const wss = new WebSocketServer({
    server,
    maxPayload: maxPayloadBytes,
    verifyClient: (
      info: { req: IncomingMessage; origin: string; secure: boolean },
      cb: (result: boolean, code?: number, message?: string) => void
    ) => {
      const req = info.req;
      if (!allowNonLoopback && !isValidLoopbackHostHeader(req.headers.host)) {
        cb(false, 403, "Forbidden Host header");
        return;
      }
      if (!isAllowedOrigin(req.headers.origin, allowNonLoopback, options.allowedOrigins)) {
        cb(false, 403, "Forbidden Origin header");
        return;
      }
      const parsed = parseRelayUrl(req.url ?? "");
      if (!parsed) {
        cb(false, 400, "Invalid ceremony relay URL or parameters");
        return;
      }

      if (authToken !== undefined) {
        const authHeader = req.headers.authorization;
        const bearer =
          typeof authHeader === "string" && authHeader.startsWith("Bearer ")
            ? authHeader.slice(7)
            : null;
        const provided = bearer ?? parsed.token;
        if (!provided || !constantTimeStringEqual(provided, authToken)) {
          cb(false, 401, "Unauthorized");
          return;
        }
      }

      const ip = normalizeClientIp(req.socket.remoteAddress);
      if ((connsByIp.get(ip) ?? 0) >= maxConnectionsPerIp) {
        cb(false, 429, "Too many connections from IP");
        return;
      }

      const existingRoom = rooms.get(parsed.roomId);
      if (!existingRoom && rooms.size >= maxRooms) {
        cb(false, 503, "Room limit reached");
        return;
      }
      if (existingRoom) {
        if (existingRoom.has(parsed.participantId)) {
          cb(false, 409, "Participant ID already connected in room");
          return;
        }
        if (existingRoom.size >= maxRoomParticipants) {
          cb(false, 503, "Room participant limit reached");
          return;
        }
      }

      cb(true);
    },
  });

  const heartbeatTimer = setInterval(() => {
    for (const room of rooms.values()) {
      for (const client of room.values()) {
        if (!client.alive) {
          client.socket.terminate();
          continue;
        }
        client.alive = false;
        if (client.socket.readyState === WebSocket.OPEN) {
          client.socket.ping();
        }
      }
    }
  }, heartbeatIntervalMs);
  heartbeatTimer.unref?.();

  wss.on("connection", (socket: WebSocket, req: IncomingMessage) => {
    const parsed = parseRelayUrl(req.url ?? "");
    if (!parsed) {
      socket.close(1008, "Invalid connection parameters");
      return;
    }
    const { roomId, participantId } = parsed;
    const ip = normalizeClientIp(req.socket.remoteAddress);

    // Re-check caps to eliminate TOCTOU between verifyClient and connection.
    if ((connsByIp.get(ip) ?? 0) >= maxConnectionsPerIp) {
      socket.close(1008, "Too many connections from IP");
      return;
    }
    let room = rooms.get(roomId);
    if (!room) {
      if (rooms.size >= maxRooms) {
        socket.close(1013, "Room limit reached");
        return;
      }
      room = new Map();
      rooms.set(roomId, room);
    }
    if (room.has(participantId)) {
      socket.close(1008, "Participant ID already connected");
      return;
    }
    if (room.size >= maxRoomParticipants) {
      socket.close(1013, "Room participant limit reached");
      return;
    }

    const client: RelayClient = {
      socket,
      roomId,
      participantId,
      ip,
      tokens: burstLimit,
      lastRefillMs: Date.now(),
      alive: true,
      rateLimited: false,
    };
    room.set(participantId, client);
    connsByIp.set(ip, (connsByIp.get(ip) ?? 0) + 1);

    socket.on("pong", () => {
      client.alive = true;
    });

    const existingPeers = [...room.keys()].filter((p) => p !== participantId);
    sendJson(socket, { type: "welcome", room: roomId, id: participantId, peers: existingPeers });
    for (const [peerId, peer] of room) {
      if (peerId !== participantId) {
        sendJson(peer.socket, { type: "peer_joined", id: participantId });
      }
    }

    socket.on("message", (data: RawData, isBinary: boolean) => {
      client.alive = true;
      if (client.rateLimited) return;
      if (isBinary) {
        client.rateLimited = true;
        socket.close(1003, "Binary frames are not allowed");
        return;
      }

      // Refill token bucket.
      const now = Date.now();
      const elapsedSec = Math.max(0, (now - client.lastRefillMs) / 1000);
      client.lastRefillMs = now;
      client.tokens = Math.min(burstLimit, client.tokens + elapsedSec * maxMessagesPerSec);
      if (client.tokens < 1) {
        client.rateLimited = true;
        socket.close(1008, "Rate limit exceeded");
        return;
      }
      client.tokens -= 1;

      const text =
        typeof data === "string"
          ? data
          : Buffer.isBuffer(data)
            ? data.toString("utf8")
            : Array.isArray(data)
              ? Buffer.concat(data).toString("utf8")
              : Buffer.from(data).toString("utf8");

      let msg: Record<string, unknown>;
      try {
        const parsedMsg = JSON.parse(text);
        if (!parsedMsg || typeof parsedMsg !== "object" || Array.isArray(parsedMsg)) {
          throw new Error("Expected JSON object");
        }
        msg = parsedMsg as Record<string, unknown>;
      } catch {
        sendJson(socket, { type: "error", code: "INVALID_JSON", message: "Invalid JSON frame" });
        return;
      }

      if (msg.type === "broadcast") {
        const activeRoom = rooms.get(roomId);
        if (!activeRoom) return;
        for (const [peerId, peer] of activeRoom) {
          if (peerId !== participantId) {
            sendJson(peer.socket, {
              type: "broadcast",
              from: participantId,
              payload: msg.payload,
            });
          }
        }
        return;
      }

      if (msg.type === "direct") {
        const to = msg.to;
        const env = msg.envelope as Partial<EncryptedPeerEnvelope> | undefined;
        if (
          typeof to !== "number" ||
          !Number.isInteger(to) ||
          to < 1 ||
          to > 255 ||
          to === participantId
        ) {
          sendJson(socket, { type: "error", code: "INVALID_TARGET", message: "Invalid direct target ID" });
          return;
        }
        if (
          !env ||
          typeof env !== "object" ||
          Array.isArray(env) ||
          env.v !== 1 ||
          env.from !== participantId ||
          env.to !== to ||
          typeof env.ceremonyId !== "string" ||
          env.ceremonyId !== roomId ||
          typeof env.senderPubKey !== "string" ||
          typeof env.iv !== "string" ||
          typeof env.tag !== "string" ||
          typeof env.ciphertext !== "string"
        ) {
          sendJson(socket, {
            type: "error",
            code: "INVALID_ENVELOPE",
            message: "Direct messages require a valid EncryptedPeerEnvelope matching roomId",
          });
          return;
        }
        const target = rooms.get(roomId)?.get(to);
        if (!target) {
          sendJson(socket, { type: "error", code: "PEER_OFFLINE", message: `Peer ${to} is not connected` });
          return;
        }
        // Forward strictly allowlisted fields so senders cannot smuggle extra properties or __proto__.
        const safeEnvelope: EncryptedPeerEnvelope = {
          v: 1,
          ceremonyId: env.ceremonyId,
          from: env.from,
          to: env.to,
          senderPubKey: env.senderPubKey,
          iv: env.iv,
          tag: env.tag,
          ciphertext: env.ciphertext,
        };
        sendJson(target.socket, {
          type: "direct",
          from: participantId,
          to,
          envelope: safeEnvelope,
        });
        return;
      }

      sendJson(socket, { type: "error", code: "UNKNOWN_TYPE", message: "Unsupported message type" });
    });

    let cleaned = false;
    const cleanup = () => {
      if (cleaned) return;
      cleaned = true;
      decrementIp(ip);
      const activeRoom = rooms.get(roomId);
      if (activeRoom && activeRoom.get(participantId) === client) {
        activeRoom.delete(participantId);
        for (const peer of activeRoom.values()) {
          sendJson(peer.socket, { type: "peer_left", id: participantId });
        }
        if (activeRoom.size === 0) {
          rooms.delete(roomId);
        }
      }
    };

    socket.on("close", cleanup);
    socket.on("error", cleanup);
  });

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => reject(err);
    server.once("error", onError);
    server.listen(port, host, () => {
      server.off("error", onError);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  const formattedHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const url = `ws://${formattedHost}:${actualPort}`;

  return {
    url,
    port: actualPort,
    host,
    async close() {
      clearInterval(heartbeatTimer);
      for (const client of wss.clients) {
        client.terminate();
      }
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
