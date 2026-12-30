import { createPublicKey } from "node:crypto";
import { describe, expect, it } from "vitest";
import WebSocket from "ws";
import {
  FrostError,
  confirmGroupKey,
  createCeremonyRelay,
  createDkgRound1Message,
  createKeyConfirmation,
  decryptPeerMessage,
  dkgFinalize,
  dkgRound1,
  dkgRound2,
  encryptPeerMessage,
  exportPendingKey,
  generatePeerEncryptionKeypair,
  openDkgRound1Message,
  type DkgRound1Package,
  type DkgRound2SharePackage,
  type EncryptedPeerEnvelope,
  type SignedCeremonyMessage,
} from "../src/index.js";
import { makeIdentities } from "./helpers.js";

function waitForOpen(ws: WebSocket): Promise<void> {
  return new Promise((resolve, reject) => {
    ws.once("open", () => resolve());
    ws.once("error", reject);
  });
}

function waitForClose(ws: WebSocket): Promise<{ code: number; reason: string }> {
  return new Promise((resolve) => {
    ws.once("close", (code, reason) => resolve({ code, reason: reason.toString("utf8") }));
  });
}

function nextJson(ws: WebSocket): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const onMsg = (data: WebSocket.RawData) => {
      cleanup();
      resolve(JSON.parse(data.toString("utf8")) as Record<string, unknown>);
    };
    const onErr = (err: Error) => {
      cleanup();
      reject(err);
    };
    const cleanup = () => {
      ws.off("message", onMsg);
      ws.off("error", onErr);
    };
    ws.on("message", onMsg);
    ws.on("error", onErr);
  });
}

describe("X25519 encrypted peer envelopes", () => {
  it("encrypts and decrypts bound to ceremonyId, direction, and sender key", () => {
    const alice = generatePeerEncryptionKeypair();
    const bob = generatePeerEncryptionKeypair();
    const env = encryptPeerMessage({
      ceremonyId: "ceremony-abc",
      from: 1,
      to: 2,
      senderKeypair: alice,
      recipientPubKey: bob.publicKey,
      plaintext: JSON.stringify({ from: 1, to: 2, share: "deadbeef" }),
    });

    const plain = decryptPeerMessage({
      expectedCeremonyId: "ceremony-abc",
      expectedFrom: 1,
      expectedTo: 2,
      expectedSenderPubKey: alice.publicKey,
      recipientPrivateKey: bob.privateKey,
      envelope: env,
    });
    expect(JSON.parse(plain).share).toBe("deadbeef");

    // Missing expectedSenderPubKey rejected by default (must pin peer key)
    expect(() =>
      decryptPeerMessage({
        expectedCeremonyId: "ceremony-abc",
        expectedFrom: 1,
        expectedTo: 2,
        recipientPrivateKey: bob.privateKey,
        envelope: env,
      })
    ).toThrow(/SENDER_KEY_REQUIRED|required/i);

    // Wrong ceremony ID rejected
    expect(() =>
      decryptPeerMessage({
        expectedCeremonyId: "ceremony-other",
        expectedFrom: 1,
        expectedTo: 2,
        expectedSenderPubKey: alice.publicKey,
        recipientPrivateKey: bob.privateKey,
        envelope: env,
      })
    ).toThrow(FrostError);

    // Wrong direction rejected
    expect(() =>
      decryptPeerMessage({
        expectedCeremonyId: "ceremony-abc",
        expectedFrom: 2,
        expectedTo: 1,
        expectedSenderPubKey: alice.publicKey,
        recipientPrivateKey: bob.privateKey,
        envelope: env,
      })
    ).toThrow(FrostError);

    // Pinned sender key mismatch rejected
    const mallory = generatePeerEncryptionKeypair();
    expect(() =>
      decryptPeerMessage({
        expectedCeremonyId: "ceremony-abc",
        expectedFrom: 1,
        expectedTo: 2,
        expectedSenderPubKey: mallory.publicKey,
        recipientPrivateKey: bob.privateKey,
        envelope: env,
      })
    ).toThrow(FrostError);

    // Tampered ciphertext rejected
    const ct = Buffer.from(env.ciphertext, "base64");
    ct[0] ^= 0xff;
    expect(() =>
      decryptPeerMessage({
        expectedCeremonyId: "ceremony-abc",
        expectedFrom: 1,
        expectedTo: 2,
        expectedSenderPubKey: alice.publicKey,
        recipientPrivateKey: bob.privateKey,
        envelope: { ...env, ciphertext: ct.toString("base64") },
      })
    ).toThrow(FrostError);

    // Malformed base64 wrapped as FrostError
    expect(() =>
      decryptPeerMessage({
        expectedCeremonyId: "ceremony-abc",
        expectedFrom: 1,
        expectedTo: 2,
        expectedSenderPubKey: alice.publicKey,
        recipientPrivateKey: bob.privateKey,
        envelope: { ...env, iv: "not!base64!!" },
      })
    ).toThrow(FrostError);
  });

  it("rejects all-zero non-contributory X25519 peer public key", () => {
    const alice = generatePeerEncryptionKeypair();
    // ASN.1 DER SPKI header for X25519 (12 bytes) + 32 zero bytes
    const x25519SpkiHeader = Buffer.from("302a300506032b656e032100", "hex");
    const zeroPubSpki = Buffer.concat([x25519SpkiHeader, Buffer.alloc(32)]).toString("base64");
    // Sanity check it parses as an X25519 public key before DH rejects it.
    createPublicKey({ key: Buffer.from(zeroPubSpki, "base64"), format: "der", type: "spki" });

    expect(() =>
      encryptPeerMessage({
        ceremonyId: "zero-test",
        from: 1,
        to: 2,
        senderKeypair: alice,
        recipientPubKey: zeroPubSpki,
        plaintext: "secret",
      })
    ).toThrow(FrostError);
  });
});

describe("Hardened WebSocket ceremony relay", () => {
  it("coordinates full encrypted 2-of-3 Pedersen DKG over blind relay", async () => {
    const relay = await createCeremonyRelay({ host: "127.0.0.1", port: 0 });
    const sockets: WebSocket[] = [];
    try {
      const ceremonyId = "dkg_room_01";
      const encKeys = [1, 2, 3].map(() => generatePeerEncryptionKeypair());
      const queues: Record<number, Record<string, unknown>[]> = { 1: [], 2: [], 3: [] };

      for (const id of [1, 2, 3]) {
        const ws = new WebSocket(`${relay.url}?room=${ceremonyId}&id=${id}`);
        sockets.push(ws);
        ws.on("message", (d) => {
          queues[id].push(JSON.parse(d.toString("utf8")) as Record<string, unknown>);
        });
        await waitForOpen(ws);
      }

      const waitForMsg = async (
        id: number,
        pred: (m: Record<string, unknown>) => boolean
      ): Promise<Record<string, unknown>> => {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const idx = queues[id].findIndex(pred);
          if (idx !== -1) return queues[id].splice(idx, 1)[0];
          await new Promise((r) => setTimeout(r, 10));
        }
        throw new Error(`Timed out waiting for message on peer ${id}`);
      };

      // Round 1: broadcast identity-signed Round 1 packages + per-ceremony X25519 pubkeys.
      const identities = makeIdentities(3);
      const r1 = [1, 2, 3].map((id) => dkgRound1({ id, threshold: 2, maxSigners: 3, ceremonyId }));
      for (let i = 0; i < 3; i++) {
        sockets[i].send(
          JSON.stringify({
            type: "broadcast",
            payload: createDkgRound1Message({
              ceremonyId,
              round1Package: r1[i].round1Package,
              encryptionPublicKey: encKeys[i].publicKey,
              identityPrivateKey: identities.keys[i].privateKey,
            }),
          })
        );
      }

      const r1ByPeer: Record<number, DkgRound1Package[]> = { 1: [], 2: [], 3: [] };
      const encPubByPeer: Record<number, Record<number, string>> = { 1: {}, 2: {}, 3: {} };
      for (const id of [1, 2, 3]) {
        for (let count = 0; count < 2; count++) {
          const msg = await waitForMsg(
            id,
            (m) =>
              m.type === "broadcast" && (m.payload as SignedCeremonyMessage).kind === "dkg-round1"
          );
          const from = msg.from as number;
          const opened = openDkgRound1Message({
            message: msg.payload as SignedCeremonyMessage,
            expectedCeremonyId: ceremonyId,
            expectedFrom: from,
            identityPublicKey: identities.pinned[String(from)],
          });
          r1ByPeer[id].push(opened.round1Package);
          encPubByPeer[id][from] = opened.encryptionPublicKey;
        }
      }

      // Round 2: compute shares and send ONLY inside X25519 encrypted envelopes.
      const r2 = r1.map((x) => dkgRound2(x.secretPackage, r1ByPeer[x.round1Package.id]));
      for (let i = 0; i < 3; i++) {
        const fromId = i + 1;
        for (const [toKey, sharePkg] of Object.entries(r2[i].outboundShares)) {
          const toId = Number(toKey);
          const envelope = encryptPeerMessage({
            ceremonyId,
            from: fromId,
            to: toId,
            senderKeypair: encKeys[i],
            recipientPubKey: encPubByPeer[fromId][toId],
            plaintext: JSON.stringify(sharePkg),
          });
          sockets[i].send(JSON.stringify({ type: "direct", to: toId, envelope }));
        }
      }

      const sharesByPeer: Record<number, DkgRound2SharePackage[]> = { 1: [], 2: [], 3: [] };
      for (const id of [1, 2, 3]) {
        for (let count = 0; count < 2; count++) {
          const msg = await waitForMsg(id, (m) => m.type === "direct");
          const env = msg.envelope as EncryptedPeerEnvelope;
          const from = env.from;
          const decrypted = decryptPeerMessage({
            expectedCeremonyId: ceremonyId,
            expectedFrom: from,
            expectedTo: id,
            expectedSenderPubKey: encPubByPeer[id][from],
            recipientPrivateKey: encKeys[id - 1].privateKey,
            envelope: env,
          });
          sharesByPeer[id].push(JSON.parse(decrypted) as DkgRound2SharePackage);
        }
      }

      const pending = [1, 2, 3].map((id) =>
        dkgFinalize(r2[id - 1].secretPackage, r1ByPeer[id], sharesByPeer[id])
      );

      // Confirmation: every participant broadcasts its signed transcript digest.
      pending.forEach((p, i) => {
        exportPendingKey(p);
        sockets[i].send(
          JSON.stringify({
            type: "broadcast",
            payload: createKeyConfirmation({
              pending: p,
              identityPrivateKey: identities.keys[i].privateKey,
            }),
          })
        );
      });
      const finalized = [];
      for (const id of [1, 2, 3]) {
        const confirmations: SignedCeremonyMessage[] = [];
        for (let count = 0; count < 2; count++) {
          const msg = await waitForMsg(
            id,
            (m) =>
              m.type === "broadcast" &&
              (m.payload as SignedCeremonyMessage).kind === "key-confirmation"
          );
          confirmations.push(msg.payload as SignedCeremonyMessage);
        }
        finalized.push(
          confirmGroupKey({
            pending: pending[id - 1],
            confirmations,
            identityPublicKeys: identities.pinned,
          })
        );
      }
      expect(finalized[0].publicKeyPackage.groupAddress).toBe(
        finalized[1].publicKeyPackage.groupAddress
      );
      expect(finalized[1].publicKeyPackage.groupAddress).toBe(
        finalized[2].publicKeyPackage.groupAddress
      );
    } finally {
      for (const s of sockets) s.terminate();
      await relay.close();
    }
  });

  it("enforces Origin, Host, duplicate ID, binary frame, and rate limits", async () => {
    const relay = await createCeremonyRelay({
      host: "127.0.0.1",
      port: 0,
      maxMessagesPerSec: 1,
      burstLimit: 2,
    });
    const sockets: WebSocket[] = [];
    try {
      // Bad Origin rejected
      const badOrigin = new WebSocket(`${relay.url}?room=room_test_1&id=1`, {
        headers: { Origin: "https://evil.example.com" },
      });
      sockets.push(badOrigin);
      const badOriginStatus = await new Promise<number>((resolve, reject) => {
        badOrigin.once("error", reject);
        badOrigin.once("unexpected-response", (_req, res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
      });
      expect(badOriginStatus).toBe(403);

      // Bad Host rejected
      const badHost = new WebSocket(`${relay.url}?room=room_test_1&id=1`, {
        headers: { Host: "evil.example.com" },
      });
      sockets.push(badHost);
      const badHostStatus = await new Promise<number>((resolve, reject) => {
        badHost.once("error", reject);
        badHost.once("unexpected-response", (_req, res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
      });
      expect(badHostStatus).toBe(403);

      // Valid connection + duplicate ID rejected (409)
      const p1 = new WebSocket(`${relay.url}?room=room_test_1&id=1`);
      sockets.push(p1);
      const p1Welcome = nextJson(p1);
      await waitForOpen(p1);
      await p1Welcome; // welcome

      const dup = new WebSocket(`${relay.url}?room=room_test_1&id=1`);
      sockets.push(dup);
      const dupStatus = await new Promise<number>((resolve, reject) => {
        dup.once("error", reject);
        dup.once("unexpected-response", (_req, res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
      });
      expect(dupStatus).toBe(409);

      // Binary frame closed with 1003
      const p2 = new WebSocket(`${relay.url}?room=room_test_1&id=2`);
      sockets.push(p2);
      await waitForOpen(p2);
      const p2Closed = waitForClose(p2);
      p2.send(Buffer.from([1, 2, 3]), { binary: true });
      expect((await p2Closed).code).toBe(1003);

      // Rate limit exceeded closed with 1008
      const p1Closed = waitForClose(p1);
      for (let i = 0; i < 6; i++) {
        p1.send(JSON.stringify({ type: "broadcast", payload: i }));
      }
      expect((await p1Closed).code).toBe(1008);
    } finally {
      for (const s of sockets) s.terminate();
      await relay.close();
    }
  });

  it("refuses non-loopback bind without opt-in, enforces authToken, strips extra envelope fields, and guards connsByIp", async () => {
    await expect(createCeremonyRelay({ host: "0.0.0.0", port: 0 })).rejects.toThrow(FrostError);

    const relay = await createCeremonyRelay({
      host: "127.0.0.1",
      port: 0,
      authToken: "secret-ceremony-token",
      maxConnectionsPerIp: 2,
    });
    const sockets: WebSocket[] = [];
    try {
      // Missing token rejected (401)
      const noToken = new WebSocket(`${relay.url}?room=room_auth_1&id=1`);
      sockets.push(noToken);
      const noTokenStatus = await new Promise<number>((resolve, reject) => {
        noToken.once("error", reject);
        noToken.once("unexpected-response", (_req, res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
      });
      expect(noTokenStatus).toBe(401);

      // Leading-zero id rejected (400)
      const leadingZero = new WebSocket(
        `${relay.url}?room=room_auth_1&id=01&token=secret-ceremony-token`
      );
      sockets.push(leadingZero);
      const lzStatus = await new Promise<number>((resolve, reject) => {
        leadingZero.once("error", reject);
        leadingZero.once("unexpected-response", (_req, res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
      });
      expect(lzStatus).toBe(400);

      // Valid connections (fills maxConnectionsPerIp=2)
      const p1 = new WebSocket(`${relay.url}?room=room_auth_1&id=1`, {
        headers: { Authorization: "Bearer secret-ceremony-token" },
      });
      const p2 = new WebSocket(`${relay.url}?room=room_auth_1&id=2&token=secret-ceremony-token`);
      sockets.push(p1, p2);
      const p1Welcome = nextJson(p1);
      const p2Welcome = nextJson(p2);
      await Promise.all([waitForOpen(p1), waitForOpen(p2)]);
      await Promise.all([p1Welcome, p2Welcome]);

      // Third connection from same IP rejected (429)
      const p3 = new WebSocket(`${relay.url}?room=room_auth_1&id=3&token=secret-ceremony-token`);
      sockets.push(p3);
      const p3Status = await new Promise<number>((resolve, reject) => {
        p3.once("error", reject);
        p3.once("unexpected-response", (_req, res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
      });
      expect(p3Status).toBe(429);

      // Extra fields / __proto__ stripped from forwarded direct envelope
      const receivedPromise = nextJson(p2);
      const alice = generatePeerEncryptionKeypair();
      const bob = generatePeerEncryptionKeypair();
      const env = encryptPeerMessage({
        ceremonyId: "room_auth_1",
        from: 1,
        to: 2,
        senderKeypair: alice,
        recipientPubKey: bob.publicKey,
        plaintext: "ok",
      });
      const rawMsg = `{"type":"direct","to":2,"envelope":${JSON.stringify({
        ...env,
        smuggled: true,
      }).slice(0, -1)},"__proto__":{"polluted":true}}}`;
      p1.send(rawMsg);
      const fwd = await receivedPromise;
      const fwdEnv = fwd.envelope as Record<string, unknown>;
      expect("smuggled" in fwdEnv).toBe(false);
      expect(Object.prototype.hasOwnProperty.call(fwdEnv, "__proto__")).toBe(false);
    } finally {
      for (const s of sockets) s.terminate();
      await relay.close();
    }
  });
});
