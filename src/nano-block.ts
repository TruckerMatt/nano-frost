// Nano state block preparation, finalization, and verification for FROST signatures.

import {
  bytesToHex,
  computeStateBlockHash,
  hexToBytes,
  nanoAddressToPublicKey,
} from "./blake2b.js";
import { verifyNanoSignature } from "./math.js";
import {
  FrostError,
  type FrostSignature,
  type PreparedNanoStateBlock,
  type SignedNanoStateBlock,
  type UnsignedNanoStateBlock,
} from "./types.js";

const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const HEX16_RE = /^[0-9a-fA-F]{16}$/;
const UINT_RE = /^(?:0|[1-9]\d{0,38})$/;
const UINT128_MAX = (1n << 128n) - 1n;

export interface PrepareNanoStateBlockInput {
  account: string;
  previous: string;
  representative: string;
  /** Balance in raw (integer decimal string, 0 <= balance <= 2^128 - 1). */
  balance: string;
  /** Either a 64-char hex link (send/receive/open/change) or a destination `nano_...` address. */
  link: string;
  /** Optional 16-char PoW work nonce. */
  work?: string;
}

/**
 * Validates and hashes a Nano state block into a PreparedNanoStateBlock whose
 * `message` (32-byte canonical block hash) can be signed by FROST.
 */
export function prepareNanoStateBlock(
  input: PrepareNanoStateBlockInput
): PreparedNanoStateBlock {
  const accountPk = nanoAddressToPublicKey(input.account);
  if (!accountPk) {
    throw new FrostError("INVALID_ACCOUNT", `Invalid Nano account address: ${input.account}`);
  }
  const repPk = nanoAddressToPublicKey(input.representative);
  if (!repPk) {
    throw new FrostError(
      "INVALID_REPRESENTATIVE",
      `Invalid Nano representative address: ${input.representative}`
    );
  }
  if (!HEX64_RE.test(input.previous)) {
    throw new FrostError("INVALID_PREVIOUS", "previous must be a 64-character hex string");
  }
  if (typeof input.balance !== "string" || !UINT_RE.test(input.balance)) {
    throw new FrostError("INVALID_BALANCE", "balance must be an unsigned decimal integer string");
  }
  const bal = BigInt(input.balance);
  if (bal < 0n || bal > UINT128_MAX) {
    throw new FrostError("INVALID_BALANCE", "balance exceeds uint128 maximum");
  }

  let linkHex: string;
  if (HEX64_RE.test(input.link)) {
    linkHex = input.link.toUpperCase();
  } else {
    const destPk = nanoAddressToPublicKey(input.link);
    if (!destPk) {
      throw new FrostError(
        "INVALID_LINK",
        `link must be a 64-char hex string or valid Nano address, got ${input.link}`
      );
    }
    linkHex = bytesToHex(destPk, true);
  }

  if (input.work !== undefined && !HEX16_RE.test(input.work)) {
    throw new FrostError("INVALID_WORK", "work must be a 16-character hex string");
  }

  const block: UnsignedNanoStateBlock = {
    type: "state",
    account: input.account,
    previous: input.previous.toUpperCase(),
    representative: input.representative,
    balance: input.balance,
    link: linkHex,
  };

  const hash = computeStateBlockHash(block);
  if (!hash) {
    throw new FrostError("BLOCK_HASH_FAILED", "Failed to compute canonical Nano state block hash");
  }

  return {
    block,
    hash,
    message: hexToBytes(hash),
    ...(input.work !== undefined ? { work: input.work.toUpperCase() } : {}),
  };
}

/**
 * Attaches an aggregated FROST signature to a PreparedNanoStateBlock, verifies it
 * against the block's account public key, and returns a standard L1 Nano state block.
 */
export function finalizeNanoStateBlock(
  prepared: PreparedNanoStateBlock,
  frostSig: FrostSignature
): SignedNanoStateBlock {
  if (!prepared?.block || prepared.block.type !== "state") {
    throw new FrostError("INVALID_BLOCK_TYPE", 'Prepared block must have type "state"');
  }
  const accountPk = nanoAddressToPublicKey(prepared.block.account);
  if (!accountPk) {
    throw new FrostError("INVALID_ACCOUNT", "Prepared block contains invalid account address");
  }
  const computedHash = computeStateBlockHash(prepared.block);
  if (!computedHash) {
    throw new FrostError("BLOCK_HASH_FAILED", "Failed to recompute canonical Nano state block hash");
  }
  if (typeof prepared.hash !== "string" || prepared.hash.toUpperCase() !== computedHash) {
    throw new FrostError("BLOCK_HASH_MISMATCH", "prepared.hash does not match recomputed block hash");
  }
  if (
    !(prepared.message instanceof Uint8Array) ||
    prepared.message.length !== 32 ||
    bytesToHex(prepared.message, true) !== computedHash
  ) {
    throw new FrostError(
      "BLOCK_MESSAGE_MISMATCH",
      "prepared.message does not match recomputed block hash"
    );
  }
  if (prepared.work !== undefined && !HEX16_RE.test(prepared.work)) {
    throw new FrostError("INVALID_WORK", "work must be a 16-character hex string");
  }
  const accountPubKeyHex = bytesToHex(accountPk, false);
  if (!verifyNanoSignature(accountPubKeyHex, frostSig.signature, prepared.message)) {
    throw new FrostError(
      "BLOCK_SIGNATURE_INVALID",
      "FROST signature does not verify against the Nano block hash and account public key"
    );
  }
  const linkNormalized = /^[0-9a-fA-F]{64}$/.test(prepared.block.link)
    ? prepared.block.link.toUpperCase()
    : bytesToHex(nanoAddressToPublicKey(prepared.block.link)!, true);
  return {
    type: "state",
    account: prepared.block.account,
    previous: prepared.block.previous.toUpperCase(),
    representative: prepared.block.representative,
    balance: prepared.block.balance,
    link: linkNormalized,
    hash: computedHash,
    signature: frostSig.signature.toUpperCase(),
    ...(prepared.work !== undefined ? { work: prepared.work.toUpperCase() } : {}),
  };
}

/**
 * Recomputes the canonical state block hash and verifies the Ed25519-BLAKE2b-512
 * signature against the block's Nano account address.
 */
export function verifySignedNanoStateBlock(block: SignedNanoStateBlock): boolean {
  try {
    if (!block || typeof block !== "object" || block.type !== "state") return false;
    const accountPk = nanoAddressToPublicKey(block.account);
    if (!accountPk) return false;
    if (block.work !== undefined && (typeof block.work !== "string" || !HEX16_RE.test(block.work))) {
      return false;
    }
    const computedHash = computeStateBlockHash(block);
    if (!computedHash) return false;
    if (typeof block.hash !== "string" || block.hash.toUpperCase() !== computedHash) return false;
    return verifyNanoSignature(
      bytesToHex(accountPk, false),
      block.signature,
      hexToBytes(computedHash)
    );
  } catch {
    return false;
  }
}
