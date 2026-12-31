import { spawn } from "node:child_process";
import { once } from "node:events";
import { buildSync } from "esbuild";
import { beforeAll, describe, expect, it } from "vitest";
import { wallet } from "../src/nano-web.js";
import WebSocket from "ws";
import {
  FrostBlameError,
  FrostError,
  aggregateSignatures,
  computeDealerDigest,
  confirmGroupKey,
  createCeremonyRelay,
  createDkgRound1Message,
  createKeyConfirmation,
  dkgFinalize,
  dkgRound1,
  dkgRound2,
  encodePoint,
  encodePointHex,
  exportKeyPackage,
  exportPendingKey,
  finalizeNanoStateBlock,
  generatePeerEncryptionKeypair,
  importKeyPackage,
  importPendingKey,
  modL,
  openDkgRound1Message,
  publicKeyToNanoAddress,
  randomScalar,
  receiveDealerShare,
  scalarMulBase,
  scalarToHex,
  signCeremonyMessage,
  signNanoBlockRound2,
  signRound1,
  signRound2,
  summarizeNanoStateBlock,
  trustedDealerKeygen,
  verifyCeremonyMessage,
  verifyKeyConfirmations,
  verifyNanoSignature,
  verifyPublicKeyPackage,
  verifySignedNanoStateBlock,
  type DkgRound1Package,
  type KeyPackage,
  type NanoBlockIntent,
  type PendingGroupKey,
  type PrepareNanoStateBlockInput,
  type PublicKeyPackage,
  type SignedCeremonyMessage,
} from "../src/index.js";
import { evalPolynomial, hashDkgPok } from "../src/math.js";
import { confirmAll, makeIdentities, runDkgToPending, runFullDkg } from "./helpers.js";

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (err) {
    if (err instanceof FrostError) return err.code;
    throw err;
  }
  return "NO_ERROR";
}

describe("F1: DKG equivocation", () => {
  it("detects a participant sending different higher commitments to different peers", () => {
    const t = 2;
    const n = 3;
    const cid = "escrow-42";
    const p1 = dkgRound1({ id: 1, threshold: t, maxSigners: n, ceremonyId: cid });
    const p2 = dkgRound1({ id: 2, threshold: t, maxSigners: n, ceremonyId: cid });

    // Participant 3 keeps C0 and its proof constant but uses a different slope per victim.
    const [a0, a1, b1, k] = [randomScalar(), randomScalar(), randomScalar(), randomScalar()];
    const C0 = scalarMulBase(a0);
    const R = scalarMulBase(k);
    const c = hashDkgPok(3, encodePoint(C0), encodePoint(R), cid);
    const proofOfKnowledge = { R: encodePointHex(R), z: scalarToHex(modL(k + a0 * c)) };
    const evil = (slope: bigint): DkgRound1Package => ({
      id: 3,
      threshold: t,
      maxSigners: n,
      commitments: [encodePointHex(C0), encodePointHex(scalarMulBase(slope))],
      proofOfKnowledge,
    });
    const share = (slope: bigint, to: number) => ({
      from: 3,
      to,
      share: scalarToHex(evalPolynomial([a0, slope], BigInt(to))),
    });

    const r1 = dkgRound2(p1.secretPackage, [p2.round1Package, evil(a1)]);
    const r2 = dkgRound2(p2.secretPackage, [p1.round1Package, evil(b1)]);
    const f1 = dkgFinalize(
      r1.secretPackage,
      [p2.round1Package, evil(a1)],
      [r2.outboundShares["1"], share(a1, 1)]
    );
    const f2 = dkgFinalize(
      r2.secretPackage,
      [p1.round1Package, evil(b1)],
      [r1.outboundShares["2"], share(b1, 2)]
    );

    // Nothing usable is exposed before confirmation.
    expect(JSON.stringify(f1)).not.toMatch(/nano_|groupPublicKey|keyPackage/);
    expect(f1.transcriptDigest).not.toBe(f2.transcriptDigest);

    // Participant 3 can sign whatever each victim wants to see; the honest pair still disagrees.
    const ids = makeIdentities(n);
    const fromP3 = signCeremonyMessage({
      ceremonyId: cid,
      from: 3,
      kind: "key-confirmation",
      payload: f1.transcriptDigest,
      identityPrivateKey: ids.keys[2].privateKey,
    });
    exportPendingKey(f2);
    const fromP2 = createKeyConfirmation({ pending: f2, identityPrivateKey: ids.keys[1].privateKey });
    const attempt = () =>
      confirmGroupKey({ pending: f1, confirmations: [fromP2, fromP3], identityPublicKeys: ids.pinned });
    expect(codeOf(attempt)).toBe("TRANSCRIPT_MISMATCH");
    // The share survives, because nobody can know here whether others already finished.
    expect(codeOf(attempt)).toBe("TRANSCRIPT_MISMATCH");
    expect(exportPendingKey(f1).signingShareHex).toMatch(/^[0-9a-f]{64}$/);
    f1.zeroize();
    expect(codeOf(attempt)).toBe("PENDING_KEY_CLOSED");
  });

  it("requires every participant's authentic confirmation and allows retrying", () => {
    const { pending, ceremonyId } = runDkgToPending(2, 3);
    const ids = makeIdentities(3);
    for (const p of pending) exportPendingKey(p);
    const [c1, c2, c3] = pending.map((p, i) =>
      createKeyConfirmation({ pending: p, identityPrivateKey: ids.keys[i].privateKey })
    );
    const confirm = (confirmations: typeof c1[], identityPublicKeys = ids.pinned) =>
      confirmGroupKey({ pending: pending[0], confirmations, identityPublicKeys });

    expect(codeOf(() => confirm([c1, c2]))).toBe("MISSING_CONFIRMATION");
    expect(codeOf(() => confirm([c2, { ...c2, from: 3 }]))).toBe("MISSING_CONFIRMATION");
    expect(codeOf(() => confirm([c2, { ...c3, ceremonyId: "old" }]))).toBe("MISSING_CONFIRMATION");
    expect(codeOf(() => confirm([c2, c3], { "2": ids.pinned["2"] }))).toBe("MISSING_IDENTITY_KEY");
    expect(codeOf(() => confirm([c2, c3], { ...ids.pinned, "3": ids.pinned["2"] }))).toBe(
      "DUPLICATE_IDENTITY_KEY"
    );
    const forged = signCeremonyMessage({
      ceremonyId,
      from: 3,
      kind: "key-confirmation",
      payload: c3.payload,
      identityPrivateKey: makeIdentities(1).keys[0].privateKey,
    });
    expect(codeOf(() => confirm([c2, forged]))).toBe("MISSING_CONFIRMATION");
    expect(codeOf(() => confirm([c2, c3], { ...ids.pinned, "3": "AAAA" }))).toBe("INVALID_IDENTITY_KEY");
    // Forged or broken messages placed first do not block the genuine one.
    const junk = [null, { from: 3 }, { ...c3, signature: 5 }] as unknown as (typeof c1)[];
    expect(confirm([...junk, forged, c2, c3]).publicKeyPackage.groupAddress).toMatch(/^nano_/);
  });
});

function signWith(keys: { keyPackage: KeyPackage; publicKeyPackage: PublicKeyPackage }[]): boolean {
  const message = new Uint8Array(32).fill(9);
  const round1 = keys.map((k) => signRound1(k.keyPackage));
  const commitments = round1.map((r) => r.commitments);
  const signatureShares = keys.map((k, i) =>
    signRound2({ keyPackage: k.keyPackage, nonces: round1[i].nonces, commitments, message })
  );
  const { publicKeyPackage } = keys[0];
  const { signature } = aggregateSignatures({ publicKeyPackage, commitments, signatureShares, message });
  return verifyNanoSignature(publicKeyPackage.groupPublicKey, signature, message);
}

describe("B1: equivocating on the confirmation", () => {
  it("cannot destroy an honest share after another member released the address", () => {
    const { pending, ceremonyId } = runDkgToPending(2, 3);
    const [a, b, m] = pending;
    const ids = makeIdentities(3);
    for (const p of pending) exportPendingKey(p);
    const [fromA, fromB, goodFromM] = pending.map((p, i) =>
      createKeyConfirmation({ pending: p, identityPrivateKey: ids.keys[i].privateKey })
    );
    const junkFromM = signCeremonyMessage({
      ceremonyId,
      from: 3,
      kind: "key-confirmation",
      payload: "00".repeat(32),
      identityPrivateKey: ids.keys[2].privateKey,
    });
    m.zeroize();

    // M completes A, but sends B a validly signed conflicting confirmation.
    const keyA = confirmGroupKey({
      pending: a,
      confirmations: [fromB, goodFromM],
      identityPublicKeys: ids.pinned,
    });
    const confirmB = (confirmations: SignedCeremonyMessage[]) =>
      confirmGroupKey({ pending: b, confirmations, identityPublicKeys: ids.pinned });
    expect(codeOf(() => confirmB([fromA, junkFromM]))).toBe("TRANSCRIPT_MISMATCH");
    expect(codeOf(() => confirmB([fromA, junkFromM]))).toBe("TRANSCRIPT_MISMATCH");

    // A forwards what it received; B finishes although it also saw the conflicting message.
    const keyB = confirmB([fromA, junkFromM, ...keyA.confirmations]);
    expect(keyB.publicKeyPackage).toEqual(keyA.publicKeyPackage);
    b.zeroize(); // The released key package has its own copy of the share.
    expect(signWith([keyA, keyB])).toBe(true);
  });
});

describe("B2: a crash after confirming does not lose the share", () => {
  function viaDealer(): PendingGroupKey[] {
    const dealer = trustedDealerKeygen({ threshold: 2, maxSigners: 2 });
    return [1, 2].map((id) =>
      receiveDealerShare({
        ceremonyId: "dealer-crash",
        keyPackage: exportKeyPackage(dealer.keyPackages[String(id)]),
        publicKeyPackage: dealer.publicKeyPackage,
      })
    );
  }

  it.each([
    ["DKG", () => runDkgToPending(2, 2).pending],
    ["dealer", viaDealer],
  ])("resumes from the stored pending key (%s)", (_name, start) => {
    const [a, b] = start();
    const ids = makeIdentities(2);
    const confirmB = () => createKeyConfirmation({ pending: b, identityPrivateKey: ids.keys[1].privateKey });
    expect(codeOf(confirmB)).toBe("PENDING_KEY_NOT_EXPORTED");
    const stored = JSON.stringify(exportPendingKey(b));
    const fromB = confirmB();
    exportPendingKey(a);
    const fromA = createKeyConfirmation({ pending: a, identityPrivateKey: ids.keys[0].privateKey });
    const keyA = confirmGroupKey({ pending: a, confirmations: [fromB], identityPublicKeys: ids.pinned });
    expect(stored).not.toMatch(/nano_|groupAddress|groupPublicKey/);
    expect(stored).toContain("UNCONFIRMED-DO-NOT-FUND");

    // B's process dies here and restarts with only the stored export.
    b.zeroize();
    expect(codeOf(confirmB)).toBe("PENDING_KEY_CLOSED");
    const restored = importPendingKey(JSON.parse(stored));
    expect(createKeyConfirmation({ pending: restored, identityPrivateKey: ids.keys[1].privateKey })).toEqual(fromB);
    const keyB = confirmGroupKey({ pending: restored, confirmations: [fromA], identityPublicKeys: ids.pinned });
    expect(keyB.publicKeyPackage).toEqual(keyA.publicKeyPackage);
    expect(signWith([keyA, keyB])).toBe(true);
  });

  it("rejects damaged exports and offers a named opt-out", () => {
    const [a, b] = runDkgToPending(2, 2).pending;
    const good = exportPendingKey(a);
    const other = exportPendingKey(b);
    for (const bad of [
      null,
      { ...good, v: 2 },
      { ...good, id: 2 },
      { ...good, transcriptDigest: "00".repeat(32) },
      { ...good, signingShareHex: other.signingShareHex },
      { ...good, vssCommitment: [...good.vssCommitment].reverse() },
      { ...good, vssCommitment: undefined },
    ]) {
      expect(codeOf(() => importPendingKey(bad as typeof good))).toBe("INVALID_PENDING_KEY");
    }
    const fresh = runDkgToPending(2, 2).pending[0];
    const identityPrivateKey = makeIdentities(1).keys[0].privateKey;
    expect(
      createKeyConfirmation({ pending: fresh, identityPrivateKey, dangerouslyAllowUnsavedShare: true }).from
    ).toBe(1);
  });

  it("lets a dealer check all confirmations before funding or deleting shares", () => {
    const dealer = trustedDealerKeygen({ threshold: 2, maxSigners: 2 });
    const ids = makeIdentities(2);
    const confirmations = [1, 2].map((id) => {
      const pending = receiveDealerShare({
        ceremonyId: "dealer-check",
        keyPackage: exportKeyPackage(dealer.keyPackages[String(id)]),
        publicKeyPackage: dealer.publicKeyPackage,
      });
      exportPendingKey(pending);
      return createKeyConfirmation({ pending, identityPrivateKey: ids.keys[id - 1].privateKey });
    });
    const check = (received: SignedCeremonyMessage[]) =>
      verifyKeyConfirmations({
        ceremonyId: "dealer-check",
        transcriptDigest: computeDealerDigest("dealer-check", dealer.publicKeyPackage),
        maxSigners: 2,
        confirmations: received,
        identityPublicKeys: ids.pinned,
      });
    expect(codeOf(() => check([confirmations[0]]))).toBe("MISSING_CONFIRMATION");
    expect(check(confirmations)).toEqual(confirmations);
  });
});

describe("F2: block-aware signing", () => {
  let finalized: ReturnType<typeof runFullDkg>["finalized"];
  let pub: PublicKeyPackage;
  let frontier: PrepareNanoStateBlockInput;
  let frontierHash: string;
  const recipient = publicKeyToNanoAddress(encodePointHex(scalarMulBase(randomScalar())));
  const attacker = publicKeyToNanoAddress(encodePointHex(scalarMulBase(randomScalar())));
  beforeAll(() => {
    finalized = runFullDkg(2, 3).finalized;
    pub = finalized[0].publicKeyPackage;
    frontier = {
      account: pub.groupAddress,
      previous: "0".repeat(64),
      representative: pub.groupAddress,
      balance: "1000",
      link: "AB".repeat(32),
    };
    frontierHash = summarizeNanoStateBlock({ block: frontier }).prepared.hash;
  });
  const send = (balance: string, to: string): PrepareNanoStateBlockInput => ({
    account: pub.groupAddress,
    previous: frontierHash,
    representative: pub.groupAddress,
    balance,
    link: to,
  });
  const approved: NanoBlockIntent = { kind: "send", amountRaw: "10", destination: recipient };

  function trySign(
    block: PrepareNanoStateBlockInput,
    previousBlock: PrepareNanoStateBlockInput | undefined,
    expected: NanoBlockIntent
  ) {
    const signers = [finalized[0].keyPackage, finalized[2].keyPackage];
    const round1 = signers.map((kp) => signRound1(kp));
    const commitments = round1.map((r) => r.commitments);
    const run = (i: number) =>
      signNanoBlockRound2({
        keyPackage: signers[i],
        nonces: round1[i].nonces,
        commitments,
        block,
        previousBlock,
        expected,
      });
    return { run, commitments, nonces: round1[0].nonces };
  }

  it("signs an approved send and produces a valid block", () => {
    const { run, commitments } = trySign(send("990", recipient), frontier, approved);
    const results = [run(0), run(1)];
    expect(results[0].summary).toMatchObject({
      kind: "send",
      amountRaw: "10",
      destination: recipient,
      representativeChanged: false,
    });
    const signature = aggregateSignatures({
      publicKeyPackage: pub,
      commitments,
      signatureShares: results.map((r) => r.signatureShare),
      message: results[0].prepared.message,
    });
    expect(verifySignedNanoStateBlock(finalizeNanoStateBlock(results[0].prepared, signature))).toBe(true);
  });

  it("refuses drains, wrong recipients, false previous balances, foreign accounts, and hidden changes", () => {
    const otherAccount = { ...frontier, account: attacker };
    const cases: [PrepareNanoStateBlockInput, PrepareNanoStateBlockInput | undefined, NanoBlockIntent, string][] = [
      [send("0", recipient), frontier, approved, "BLOCK_INTENT_MISMATCH"],
      [send("990", attacker), frontier, approved, "BLOCK_INTENT_MISMATCH"],
      [{ ...send("990", recipient), representative: attacker }, frontier, approved, "BLOCK_INTENT_MISMATCH"],
      [send("990", recipient), undefined, approved, "PREVIOUS_BLOCK_REQUIRED"],
      // The coordinator claims the balance was 100, so that a send of 910 looks like a send of 10.
      [send("90", recipient), { ...frontier, balance: "100" }, approved, "PREVIOUS_BLOCK_MISMATCH"],
      [otherAccount, undefined, { kind: "open", amountRaw: "1000" }, "ACCOUNT_MISMATCH"],
      [
        send("990", recipient),
        frontier,
        { kind: "receive", amountRaw: "10", sourceBlockHash: "AB".repeat(32) },
        "BLOCK_INTENT_MISMATCH",
      ],
    ];
    for (const [block, previous, intent, code] of cases) {
      const { run, nonces } = trySign(block, previous, intent);
      expect(codeOf(() => run(0))).toBe(code);
      expect(() => nonces.consume()).toThrow(FrostError);
    }
  });
});

describe("F3/F8/F10: relay exposure and lifecycle", () => {
  it("refuses to be reachable beyond loopback without a strong token", async () => {
    for (const authToken of [undefined, "", "short"]) {
      await expect(
        createCeremonyRelay({ host: "127.0.0.1", port: 0, allowNonLoopback: true, authToken }).then((r) => r.close())
      ).rejects.toMatchObject({ code: expect.stringMatching(/AUTH_TOKEN|OPTION/) });
    }
  });

  async function cliRelayStatus(authToken: string): Promise<number> {
    const bundle = buildSync({
      entryPoints: ["src/cli.ts"],
      bundle: true,
      write: false,
      format: "esm",
      platform: "node",
      packages: "external",
    }).outputFiles[0].text;
    const child = spawn(process.execPath, ["--input-type=module", "-", "relay", "--port", "0"], {
      env: { ...process.env, NANO_FROST_AUTH_TOKEN: authToken },
      stdio: ["pipe", "pipe", "ignore"],
    });
    try {
      child.stdin.end(bundle);
      const [line] = (await once(child.stdout, "data")) as [Buffer];
      const url = /ws:\/\/\S+/.exec(line.toString("utf8"))?.[0];
      const ws = new WebSocket(`${url}?room=cli_room_1&id=3`);
      ws.on("error", () => {});
      const status = await new Promise<number>((resolve) => {
        ws.once("open", () => resolve(101));
        ws.once("unexpected-response", (_req, res) => {
          res.destroy();
          resolve(res.statusCode ?? 0);
        });
      });
      ws.terminate();
      return status;
    } finally {
      child.kill();
      await once(child, "exit");
    }
  }

  it("applies NANO_FROST_AUTH_TOKEN in the CLI relay and treats an empty one as unset", async () => {
    expect(await cliRelayStatus("cli-token-0123456789")).toBe(401);
    expect(await cliRelayStatus("")).toBe(101);
  });

  it("rejects instead of crashing when the port is in use", async () => {
    const first = await createCeremonyRelay({ host: "127.0.0.1", port: 0 });
    try {
      const port = Number(new URL(first.url).port);
      await expect(createCeremonyRelay({ host: "127.0.0.1", port })).rejects.toMatchObject({
        code: "EADDRINUSE",
      });
    } finally {
      await first.close();
    }
  });

  it("lets a full default-size room connect from one address", async () => {
    const relay = await createCeremonyRelay({ host: "127.0.0.1", port: 0 });
    const sockets = Array.from(
      { length: 16 },
      (_, i) => new WebSocket(`${relay.url}?room=nat_room_1&id=${i + 1}`)
    );
    try {
      await Promise.all(sockets.map((s) => once(s, "open")));
    } finally {
      for (const s of sockets) s.terminate();
      await relay.close();
    }
  });
});

describe("F4: verifiable trusted dealer", () => {
  it("accepts honest shares only after all participants confirm the same commitments", () => {
    const dealer = trustedDealerKeygen({ threshold: 2, maxSigners: 3 });
    const pending = [1, 2, 3].map((id) =>
      receiveDealerShare({
        ceremonyId: "dealer-1",
        keyPackage: exportKeyPackage(dealer.keyPackages[String(id)]),
        publicKeyPackage: dealer.publicKeyPackage,
      })
    );
    for (const k of confirmAll(pending)) {
      expect(k.publicKeyPackage.groupAddress).toBe(dealer.publicKeyPackage.groupAddress);
    }
  });

  it("rejects a share that is not on the committed polynomial and missing commitments", () => {
    const dealer = trustedDealerKeygen({ threshold: 2, maxSigners: 3 });
    const badScalar = randomScalar();
    const badShare = encodePointHex(scalarMulBase(badScalar));
    const keyPackage = {
      ...exportKeyPackage(dealer.keyPackages["3"]),
      signingShareHex: scalarToHex(badScalar),
      verifyingShare: badShare,
    };
    const badPub = {
      ...dealer.publicKeyPackage,
      verifyingShares: { ...dealer.publicKeyPackage.verifyingShares, "3": badShare },
    };
    const receive = (publicKeyPackage: PublicKeyPackage) =>
      codeOf(() => receiveDealerShare({ ceremonyId: "dealer-2", keyPackage, publicKeyPackage }));
    expect(receive(badPub)).toBe("INVALID_PUBLIC_KEY_PACKAGE");
    expect(receive(dealer.publicKeyPackage)).toBe("KEY_PACKAGE_MISMATCH");

    // Also caught when reloading, with or without published commitments.
    expect(() => importKeyPackage(keyPackage, badPub)).toThrow(FrostError);
    const { vssCommitment: _drop, ...legacy } = badPub;
    expect(() => importKeyPackage(keyPackage, legacy)).toThrow(FrostError);
    const { vssCommitment: _drop2, ...honestLegacy } = dealer.publicKeyPackage;
    expect(verifyPublicKeyPackage(honestLegacy).groupAddress).toBe(dealer.publicKeyPackage.groupAddress);
    expect(
      codeOf(() =>
        receiveDealerShare({
          ceremonyId: "dealer-3",
          keyPackage: exportKeyPackage(dealer.keyPackages["1"]),
          publicKeyPackage: honestLegacy,
        })
      )
    ).toBe("MISSING_VSS_COMMITMENT");
  });

  it("detects a dealer that gives participants different polynomials for one group key", () => {
    const secret = randomScalar();
    const existing = {
      threshold: 2,
      maxSigners: 2,
      existingSecretScalar: scalarToHex(secret),
      expectedAddress: publicKeyToNanoAddress(encodePointHex(scalarMulBase(secret))),
    };
    const pending = [1, 2].map((id) => {
      const dealer = trustedDealerKeygen(existing);
      return receiveDealerShare({
        ceremonyId: "dealer-4",
        keyPackage: exportKeyPackage(dealer.keyPackages[String(id)]),
        publicKeyPackage: dealer.publicKeyPackage,
      });
    });
    expect(codeOf(() => confirmAll(pending))).toBe("TRANSCRIPT_MISMATCH");
  });
});

describe("F5: importing an existing Nano key", () => {
  // Deterministic throwaway wallets; nanocurrency-web is the independent oracle.
  const accounts = Array.from({ length: 24 }, (_, i) =>
    wallet.fromLegacySeed((i + 1).toString(16).padStart(64, "0")).accounts[0]
  );

  it("derives the wallet's address from its private key", () => {
    for (const { privateKey, address } of accounts) {
      const dealer = trustedDealerKeygen({
        threshold: 2,
        maxSigners: 2,
        existingPrivateKey: privateKey,
        expectedAddress: address,
      });
      expect(dealer.publicKeyPackage.groupAddress).toBe(publicKeyToNanoAddress(accountKey(address)));
    }
  });

  it("never accepts a private key passed as a scalar, a wrong address, or no address", () => {
    for (const { privateKey, address } of accounts) {
      expect(() =>
        trustedDealerKeygen({
          threshold: 2,
          maxSigners: 2,
          existingSecretScalar: privateKey,
          expectedAddress: address,
        })
      ).toThrow(FrostError);
    }
    const { privateKey } = accounts[0];
    const deal = (o: object) =>
      codeOf(() => trustedDealerKeygen({ threshold: 2, maxSigners: 2, existingPrivateKey: privateKey, ...o }));
    expect(deal({})).toBe("EXPECTED_ADDRESS_REQUIRED");
    expect(deal({ expectedAddress: accounts[1].address })).toBe("ADDRESS_MISMATCH");
    expect(
      codeOf(() =>
        trustedDealerKeygen({ threshold: 2, maxSigners: 2, existingSecretScalar: scalarToHex(randomScalar()) })
      )
    ).toBe("EXPECTED_ADDRESS_REQUIRED");
  });

  function accountKey(address: string): string {
    return accounts.find((a) => a.address === address)!.publicKey;
  }
});

describe("F6: ceremony ID is mandatory", () => {
  it("refuses Round 1 without one and carries it through later rounds", () => {
    expect(() =>
      dkgRound1({ id: 1, threshold: 2, maxSigners: 3 } as unknown as Parameters<typeof dkgRound1>[0])
    ).toThrow(FrostError);
    const a = dkgRound1({ id: 1, threshold: 2, maxSigners: 2, ceremonyId: "now" });
    const old = dkgRound1({ id: 2, threshold: 2, maxSigners: 2, ceremonyId: "earlier" });
    expect(() => dkgRound2(a.secretPackage, [old.round1Package])).toThrow(FrostBlameError);
  });
});

describe("F7: malformed signing commitments are attributed", () => {
  it("blames the participant that sent an identity or undecodable commitment", () => {
    const { finalized } = runFullDkg(2, 3);
    const own = signRound1(finalized[0].keyPackage);
    const peer = signRound1(finalized[1].keyPackage).commitments;
    const identity = "01" + "00".repeat(31);
    for (const bad of [{ ...peer, hiding: identity }, { ...peer, binding: "zz" }]) {
      const attempt = () =>
        aggregateSignatures({
          publicKeyPackage: finalized[0].publicKeyPackage,
          commitments: [own.commitments, bad],
          signatureShares: [
            { id: 1, share: scalarToHex(1n) },
            { id: 2, share: scalarToHex(1n) },
          ],
          message: new Uint8Array(32),
        });
      expect(attempt).toThrow(FrostBlameError);
      try {
        attempt();
      } catch (err) {
        expect((err as FrostBlameError).culpritId).toBe(2);
      }
    }
  });
});

describe("F9: per-ceremony encryption keys authenticated by identity keys", () => {
  it("rejects a swapped encryption key, sender, ceremony, or message kind", () => {
    const ids = makeIdentities(2);
    const { round1Package } = dkgRound1({ id: 1, threshold: 2, maxSigners: 2, ceremonyId: "c-1" });
    const enc = generatePeerEncryptionKeypair();
    const message = createDkgRound1Message({
      ceremonyId: "c-1",
      round1Package,
      encryptionPublicKey: enc.publicKey,
      identityPrivateKey: ids.keys[0].privateKey,
    });
    const base = {
      message,
      expectedCeremonyId: "c-1",
      expectedFrom: 1,
      identityPublicKey: ids.pinned["1"],
    };
    expect(openDkgRound1Message(base).encryptionPublicKey).toBe(enc.publicKey);

    const swapped = message.payload.replace(enc.publicKey, generatePeerEncryptionKeypair().publicKey);
    expect(swapped).not.toBe(message.payload);
    expect(codeOf(() => openDkgRound1Message({ ...base, message: { ...message, payload: swapped } }))).toBe(
      "INVALID_IDENTITY_SIGNATURE"
    );
    expect(codeOf(() => openDkgRound1Message({ ...base, identityPublicKey: ids.pinned["2"] }))).toBe(
      "INVALID_IDENTITY_SIGNATURE"
    );
    expect(codeOf(() => openDkgRound1Message({ ...base, expectedCeremonyId: "c-2" }))).toBe(
      "SIGNED_MESSAGE_MISMATCH"
    );
    expect(codeOf(() => verifyCeremonyMessage({ ...base, expectedKind: "key-confirmation" }))).toBe(
      "SIGNED_MESSAGE_MISMATCH"
    );
  });
});
