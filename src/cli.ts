// CLI for nano-frost: dkg-demo, dealer, verify, relay.

import { readFileSync } from "node:fs";
import { createCeremonyRelay } from "./ceremony-relay.js";
import { dkgFinalize, dkgRound1, dkgRound2, trustedDealerKeygen } from "./dkg.js";
import { confirmGroupKey, createKeyConfirmation } from "./group-key.js";
import { generateCeremonyId, generateIdentityKeypair } from "./identity.js";
import { verifyNanoSignature, hexToBytes } from "./math.js";
import { verifySignedNanoStateBlock } from "./nano-block.js";
import { aggregateSignatures, signRound1, signRound2 } from "./signing.js";
import type {
  DkgRound1Package,
  DkgRound2SharePackage,
  SignedNanoStateBlock,
} from "./types.js";

const VERSION = "0.2.0";

function getFlag(args: string[], name: string): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === name) {
      if (i + 1 >= args.length || args[i + 1].startsWith("--")) {
        throw new Error(`Flag ${name} requires a value`);
      }
      return args[i + 1];
    }
    if (arg.startsWith(`${name}=`)) {
      const val = arg.slice(name.length + 1);
      if (val.length === 0) throw new Error(`Flag ${name} requires a non-empty value`);
      return val;
    }
  }
  return undefined;
}

function parseIntFlag(args: string[], name: string, fallback: number): number {
  const raw = getFlag(args, name);
  if (raw === undefined) return fallback;
  if (!/^\d+$/.test(raw)) {
    throw new Error(`Invalid unsigned integer for ${name}: ${raw}`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n)) {
    throw new Error(`Integer out of range for ${name}: ${raw}`);
  }
  return n;
}

function printHelp(): void {
  console.log(`nano-frost v${VERSION} — FROST t-of-n threshold signatures for Nano (XNO)

Usage:
  nano-frost <command> [options]

Commands:
  dkg-demo [--threshold 2] [--participants 3]
      Run an in-memory 2-round Pedersen DKG + signing demo (verifies signature).
  dealer [--threshold 2] [--participants 3]
      Generate a trusted-dealer group key and print public metadata (no secret shares printed).
  verify --block <file.json>
      Verify a signed Nano state block JSON file.
  verify --pubkey <hex> --sig <hex> --msg <hex>
      Verify a raw Ed25519-BLAKE2b-512 signature.
  relay [--host 127.0.0.1] [--port 8787] [--allow-non-loopback] [--allowed-origins a,b]
        [--max-room-participants 16] [--max-connections-per-ip 16]
      Start a hardened blind WebSocket ceremony relay for DKG/signing rounds.
      Set NANO_FROST_AUTH_TOKEN to require bearer authentication (at least 16 characters;
      mandatory with --allow-non-loopback).

Options:
  -v, --version    Show version
  -h, --help       Show help`);
}

function assertKnownFlags(
  args: string[],
  valueFlags: readonly string[],
  boolFlags: readonly string[] = []
): void {
  const valSet = new Set(valueFlags);
  const boolSet = new Set(boolFlags);
  for (let i = 1; i < args.length; i++) {
    const arg = args[i];
    if (boolSet.has(arg)) continue;
    const eqIdx = arg.indexOf("=");
    const flagName = eqIdx === -1 ? arg : arg.slice(0, eqIdx);
    if (valSet.has(flagName)) {
      if (eqIdx === -1) i++; // skip value
      continue;
    }
    throw new Error(`Unknown flag: ${arg}. Run with --help for usage.`);
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
    printHelp();
    return;
  }
  if (args.includes("-v") || args.includes("--version")) {
    console.log(VERSION);
    return;
  }

  const cmd = args[0];
  if (cmd === "dkg-demo") {
    assertKnownFlags(args, ["--threshold", "--participants"]);
    const threshold = parseIntFlag(args, "--threshold", 2);
    const maxSigners = parseIntFlag(args, "--participants", 3);

    const ceremonyId = generateCeremonyId();
    const r1 = Array.from({ length: maxSigners }, (_, idx) =>
      dkgRound1({ id: idx + 1, threshold, maxSigners, ceremonyId })
    );
    const r1Pkgs: DkgRound1Package[] = r1.map((x) => x.round1Package);

    const r2 = r1.map((x) =>
      dkgRound2(
        x.secretPackage,
        r1Pkgs.filter((p) => p.id !== x.round1Package.id)
      )
    );

    const pending = r2.map((x, idx) => {
      const id = idx + 1;
      const received: DkgRound2SharePackage[] = [];
      for (let j = 0; j < maxSigners; j++) {
        if (j === idx) continue;
        received.push(r2[j].outboundShares[String(id)]);
      }
      return dkgFinalize(
        x.secretPackage,
        r1Pkgs.filter((p) => p.id !== id),
        received
      );
    });

    // Every participant confirms the same transcript before anyone learns the address.
    const identities = pending.map(() => generateIdentityKeypair());
    const identityPublicKeys = Object.fromEntries(identities.map((k, i) => [String(i + 1), k.publicKey]));
    const confirmations = pending.map((p, i) =>
      createKeyConfirmation({
        pending: p,
        identityPrivateKey: identities[i].privateKey,
        dangerouslyAllowUnsavedShare: true, // Demo keys are thrown away.
      })
    );
    const finalized = pending.map((p) =>
      confirmGroupKey({ pending: p, confirmations, identityPublicKeys })
    );

    try {
      const pub = finalized[0].publicKeyPackage;
      const message = new TextEncoder().encode("nano-frost-demo-message");
      const signerIndices = Array.from({ length: threshold }, (_, i) => i);
      const round1Sign = signerIndices.map((idx) => signRound1(finalized[idx].keyPackage));
      const commitments = round1Sign.map((x) => x.commitments);
      const shares = signerIndices.map((idx, pos) =>
        signRound2({
          keyPackage: finalized[idx].keyPackage,
          nonces: round1Sign[pos].nonces,
          commitments,
          message,
        })
      );
      const sig = aggregateSignatures({
        publicKeyPackage: pub,
        commitments,
        signatureShares: shares,
        message,
      });
      const ok = verifyNanoSignature(pub.groupPublicKey, sig.signature, message);

      console.log(
        JSON.stringify(
          {
            warning: "Demo only: all shares are destroyed on exit. Never send funds to this address.",
            ciphersuite: pub.ciphersuite,
            threshold,
            maxSigners,
            signersUsed: commitments.map((c) => c.id),
            groupPublicKey: pub.groupPublicKey,
            groupAddress: pub.groupAddress,
            signature: sig.signature,
            verified: ok,
          },
          null,
          2
        )
      );
      if (!ok) process.exitCode = 1;
    } finally {
      for (const f of finalized) f.keyPackage.signingShare.zeroize();
      for (const p of pending) p.zeroize();
    }
    return;
  }

  if (cmd === "dealer") {
    assertKnownFlags(args, ["--threshold", "--participants"]);
    const threshold = parseIntFlag(args, "--threshold", 2);
    const maxSigners = parseIntFlag(args, "--participants", 3);
    const result = trustedDealerKeygen({ threshold, maxSigners });
    for (const kp of Object.values(result.keyPackages)) {
      kp.signingShare.zeroize();
    }
    console.log(
      JSON.stringify(
        {
          warning:
            "Demo only: the shares are destroyed on exit. Never send funds to this address. Use the library API with encrypted storage for real keys.",
          publicKeyPackage: result.publicKeyPackage,
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === "verify") {
    assertKnownFlags(args, ["--block", "--pubkey", "--sig", "--msg"]);
    const blockPath = getFlag(args, "--block");
    if (blockPath) {
      const raw = readFileSync(blockPath, "utf8");
      const parsed: unknown = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Block JSON must be an object");
      }
      const block = parsed as SignedNanoStateBlock;
      const valid = verifySignedNanoStateBlock(block);
      console.log(JSON.stringify({ valid, account: block.account, hash: block.hash }));
      if (!valid) process.exitCode = 1;
      return;
    }
    const pubkey = getFlag(args, "--pubkey");
    const sig = getFlag(args, "--sig");
    const msg = getFlag(args, "--msg");
    if (!pubkey || !sig || !msg) {
      throw new Error("verify requires either --block <file> or --pubkey, --sig, and --msg");
    }
    const valid = verifyNanoSignature(pubkey, sig, hexToBytes(msg));
    console.log(JSON.stringify({ valid }));
    if (!valid) process.exitCode = 1;
    return;
  }

  if (cmd === "relay") {
    assertKnownFlags(args, [
      "--host",
      "--port",
      "--allowed-origins",
      "--max-room-participants",
      "--max-connections-per-ip",
    ], ["--allow-non-loopback"]);
    const maxRoomParticipants = parseIntFlag(args, "--max-room-participants", 16);
    const host = getFlag(args, "--host") ?? "127.0.0.1";
    const port = parseIntFlag(args, "--port", 8787);
    if (port < 0 || port > 65535) {
      throw new Error(`Invalid port: ${port} (expected 0..65535)`);
    }
    const allowNonLoopback = args.includes("--allow-non-loopback");
    const originsRaw = getFlag(args, "--allowed-origins");
    const allowedOrigins = originsRaw
      ? originsRaw.split(",").map((s) => s.trim()).filter(Boolean)
      : undefined;
    // An empty variable (common in env files) means "not set". Beyond loopback the relay then refuses.
    const authToken = process.env.NANO_FROST_AUTH_TOKEN || undefined;
    if (authToken === undefined && process.env.NANO_FROST_AUTH_TOKEN !== undefined) {
      console.error("Warning: NANO_FROST_AUTH_TOKEN is empty, so no token is required to connect.");
    }
    const relay = await createCeremonyRelay({
      host,
      port,
      allowNonLoopback,
      allowedOrigins,
      authToken,
      maxRoomParticipants,
      maxConnectionsPerIp: parseIntFlag(args, "--max-connections-per-ip", maxRoomParticipants),
    });
    console.log(`nano-frost ceremony relay listening on ${relay.url}`);
    let shuttingDown = false;
    const shutdown = async () => {
      if (shuttingDown) return;
      shuttingDown = true;
      try {
        await relay.close();
      } catch (err) {
        console.error(`Shutdown error: ${err instanceof Error ? err.message : String(err)}`);
        process.exitCode = 1;
      }
      process.exit();
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return;
  }

  throw new Error(`Unknown command: ${cmd}. Run with --help for usage.`);
}

main().catch((err) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
