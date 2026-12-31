// Nano state block preparation, finalization, and verification for FROST signatures.

import {
  bytesToHex,
  computeStateBlockHash,
  hexToBytes,
  nanoAddressToPublicKey,
  publicKeyToNanoAddress,
} from "./blake2b.js";
import { verifyNanoSignature } from "./math.js";
import { signRound2, type FrostSigningNonces } from "./signing.js";
import {
  FrostError,
  type FrostSignature,
  type KeyPackage,
  type PreparedNanoStateBlock,
  type SignatureShare,
  type SignedNanoStateBlock,
  type SigningCommitments,
  type UnsignedNanoStateBlock,
} from "./types.js";

const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const HEX16_RE = /^[0-9a-fA-F]{16}$/;
const UINT_RE = /^(?:0|[1-9]\d{0,38})$/;
const ZERO_HASH = "0".repeat(64);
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

export type NanoBlockKind = "open" | "receive" | "send" | "change";

/** What a state block does, derived only from hash-verified block contents. */
export interface NanoBlockSummary {
  readonly kind: NanoBlockKind;
  readonly account: string;
  /** Raw amount moved in or out ("0" for change). */
  readonly amountRaw: string;
  readonly previousBalanceRaw: string;
  readonly newBalanceRaw: string;
  readonly representative: string;
  readonly representativeChanged: boolean;
  /** Recipient (send only). */
  readonly destination?: string;
  /** Send block being received (open and receive only). */
  readonly sourceBlockHash?: string;
  readonly hash: string;
}

/** What the signer agreed to sign. Must come from the signer, never from the coordinator's request. */
export interface NanoBlockIntent {
  kind: NanoBlockKind;
  /** Required except for change blocks. */
  amountRaw?: string;
  /** Required for send. */
  destination?: string;
  /** Required for open and receive. */
  sourceBlockHash?: string;
  /** Required for open and whenever the block changes the representative. */
  representative?: string;
}

function normalizeAddress(address: unknown, field: string): string {
  const pk = typeof address === "string" ? nanoAddressToPublicKey(address) : null;
  if (!pk) throw new FrostError("INVALID_ADDRESS", `${field} is not a valid Nano address`);
  return publicKeyToNanoAddress(pk);
}

/**
 * Derives what a state block does. The old balance is taken only from `previousBlock`, which must hash
 * to `block.previous`, so a wrong balance claimed by a node or coordinator cannot disguise a send.
 * `previousBlock` is required unless `previous` is all zeros (account opening).
 */
export function summarizeNanoStateBlock(params: {
  block: PrepareNanoStateBlockInput;
  previousBlock?: PrepareNanoStateBlockInput;
}): { prepared: PreparedNanoStateBlock; summary: NanoBlockSummary } {
  const prepared = prepareNanoStateBlock({ ...params.block });
  const { block, hash } = prepared;
  const account = normalizeAddress(block.account, "account");
  const representative = normalizeAddress(block.representative, "representative");
  const isOpen = block.previous === ZERO_HASH;

  let previousBalance = 0n;
  let previousRepresentative: string | undefined;
  if (isOpen) {
    if (params.previousBlock !== undefined) {
      throw new FrostError("PREVIOUS_BLOCK_MISMATCH", "An opening block has no previous block");
    }
  } else {
    if (!params.previousBlock) {
      throw new FrostError(
        "PREVIOUS_BLOCK_REQUIRED",
        "previousBlock (the account's frontier state block) is required to verify the balance change"
      );
    }
    const previous = prepareNanoStateBlock({ ...params.previousBlock });
    if (previous.hash !== block.previous) {
      throw new FrostError("PREVIOUS_BLOCK_MISMATCH", "previousBlock does not hash to block.previous");
    }
    if (normalizeAddress(previous.block.account, "previousBlock account") !== account) {
      throw new FrostError("PREVIOUS_BLOCK_MISMATCH", "previousBlock belongs to a different account");
    }
    previousBalance = BigInt(previous.block.balance);
    previousRepresentative = normalizeAddress(previous.block.representative, "previous representative");
  }

  const newBalance = BigInt(block.balance);
  const linkIsZero = block.link === ZERO_HASH;
  let kind: NanoBlockKind;
  let amount: bigint;
  if (newBalance > previousBalance) {
    kind = isOpen ? "open" : "receive";
    amount = newBalance - previousBalance;
    if (linkIsZero) throw new FrostError("INVALID_LINK", `A ${kind} block needs a source block hash as link`);
  } else if (newBalance < previousBalance) {
    kind = "send";
    amount = previousBalance - newBalance;
  } else {
    kind = "change";
    amount = 0n;
    if (isOpen || !linkIsZero) {
      throw new FrostError("INVALID_BLOCK", "Block neither moves funds nor is a valid representative change");
    }
  }

  return {
    prepared,
    summary: {
      kind,
      account,
      amountRaw: amount.toString(),
      previousBalanceRaw: previousBalance.toString(),
      newBalanceRaw: newBalance.toString(),
      representative,
      representativeChanged: representative !== previousRepresentative,
      ...(kind === "send" ? { destination: publicKeyToNanoAddress(block.link) } : {}),
      ...(kind === "open" || kind === "receive" ? { sourceBlockHash: block.link } : {}),
      hash,
    },
  };
}

function assertMatchesIntent(summary: NanoBlockSummary, expected: NanoBlockIntent): void {
  const refuse = (what: string) =>
    new FrostError("BLOCK_INTENT_MISMATCH", `Refusing to sign: block ${what} is not what the signer approved`);
  if (!expected || summary.kind !== expected.kind) throw refuse(`type "${summary.kind}"`);
  if (summary.kind !== "change" && summary.amountRaw !== expected.amountRaw) {
    throw refuse(`amount ${summary.amountRaw} raw`);
  }
  if (
    summary.destination !== undefined &&
    summary.destination !== normalizeAddress(expected.destination, "expected.destination")
  ) {
    throw refuse(`destination ${summary.destination}`);
  }
  if (
    summary.sourceBlockHash !== undefined &&
    summary.sourceBlockHash !== String(expected.sourceBlockHash).toUpperCase()
  ) {
    throw refuse(`source ${summary.sourceBlockHash}`);
  }
  const mustStateRepresentative = summary.representativeChanged || expected.representative !== undefined;
  if (
    mustStateRepresentative &&
    (expected.representative === undefined ||
      summary.representative !== normalizeAddress(expected.representative, "expected.representative"))
  ) {
    throw refuse(`representative ${summary.representative}`);
  }
}

/**
 * Block-aware FROST Round 2: the recommended way for a signer to sign.
 * Rebuilds the hash from the block fields, checks that the block belongs to this group's account,
 * derives its effect from the hash-verified previous block, and signs only if that equals `expected`.
 * The nonces are destroyed on any refusal.
 */
export function signNanoBlockRound2(params: {
  keyPackage: KeyPackage;
  nonces: FrostSigningNonces;
  commitments: readonly SigningCommitments[];
  block: PrepareNanoStateBlockInput;
  previousBlock?: PrepareNanoStateBlockInput;
  expected: NanoBlockIntent;
}): { signatureShare: SignatureShare; prepared: PreparedNanoStateBlock; summary: NanoBlockSummary } {
  const { keyPackage, nonces, commitments, block, previousBlock, expected } = params;
  try {
    const { prepared, summary } = summarizeNanoStateBlock({ block, previousBlock });
    if (summary.account !== publicKeyToNanoAddress(keyPackage.groupPublicKey)) {
      throw new FrostError("ACCOUNT_MISMATCH", "Block account is not this key's group account");
    }
    assertMatchesIntent(summary, expected);
    const signatureShare = signRound2({ keyPackage, nonces, commitments, message: prepared.message });
    return { signatureShare, prepared, summary };
  } catch (err) {
    nonces.zeroize();
    throw err;
  }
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
