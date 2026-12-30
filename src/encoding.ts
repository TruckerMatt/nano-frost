// Shared strict encodings for ceremony IDs, base64 fields, and length-prefixed transcripts.

import { FrostError } from "./types.js";

const STRICT_B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const MAX_CEREMONY_ID_LEN = 128;

export function assertValidCeremonyId(ceremonyId: unknown): asserts ceremonyId is string {
  if (
    typeof ceremonyId !== "string" ||
    ceremonyId.length === 0 ||
    ceremonyId.length > MAX_CEREMONY_ID_LEN ||
    // Lone surrogates all encode to U+FFFD, so two different IDs could hash alike.
    Buffer.from(ceremonyId, "utf8").toString("utf8") !== ceremonyId
  ) {
    throw new FrostError(
      "INVALID_CEREMONY_ID",
      `ceremonyId must be a non-empty string up to ${MAX_CEREMONY_ID_LEN} characters`
    );
  }
}

export function decodeStrictBase64(value: unknown, field: string, allowEmpty = false): Buffer {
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

/** Concatenates parts, each preceded by its 4-byte big-endian UTF-8 length. */
export function lengthPrefixedParts(...parts: (string | number)[]): Buffer {
  const chunks: Buffer[] = [];
  for (const part of parts) {
    const b = Buffer.from(String(part), "utf8");
    const len = Buffer.alloc(4);
    len.writeUInt32BE(b.length, 0);
    chunks.push(len, b);
  }
  return Buffer.concat(chunks);
}
