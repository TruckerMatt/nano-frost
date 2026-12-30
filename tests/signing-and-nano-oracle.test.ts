import { describe, expect, it } from "vitest";
import { tools } from "../src/nano-web.js";
import {
  FrostBlameError,
  FrostError,
  aggregateSignatures,
  dkgFinalize,
  dkgRound1,
  dkgRound2,
  finalizeNanoStateBlock,
  hexToScalar,
  modL,
  prepareNanoStateBlock,
  scalarToHex,
  signRound1,
  signRound2,
  verifyNanoSignature,
  verifySignedNanoStateBlock,
  type DkgRound2SharePackage,
  type KeyPackage,
  type PublicKeyPackage,
} from "../src/index.js";

function setupDkg(threshold: number, maxSigners: number) {
  const r1 = Array.from({ length: maxSigners }, (_, i) =>
    dkgRound1({ id: i + 1, threshold, maxSigners })
  );
  const r1Pkgs = r1.map((x) => x.round1Package);
  const r2 = r1.map((x) =>
    dkgRound2(
      x.secretPackage,
      r1Pkgs.filter((p) => p.id !== x.round1Package.id)
    )
  );
  const finalized = r2.map((x, idx) => {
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
  return {
    keyPackages: finalized.map((f) => f.keyPackage),
    publicKeyPackage: finalized[0].publicKeyPackage,
  };
}

function thresholdSign(
  subsetKeys: KeyPackage[],
  publicKeyPackage: PublicKeyPackage,
  message: Uint8Array,
  reverseCommitmentOrder = false
) {
  const r1 = subsetKeys.map((kp) => signRound1(kp));
  const commitments = r1.map((x) => x.commitments);
  const orderedCommitments = reverseCommitmentOrder ? [...commitments].reverse() : commitments;
  const shares = subsetKeys.map((kp, i) =>
    signRound2({
      keyPackage: kp,
      nonces: r1[i].nonces,
      commitments: orderedCommitments,
      message,
    })
  );
  return aggregateSignatures({
    publicKeyPackage,
    commitments: orderedCommitments,
    signatureShares: shares,
    message,
  });
}

const KNOWN_REP = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
const ZERO_PREV = "0".repeat(64);
const SAMPLE_HASH = "A".repeat(64);

describe("Nano L1 Oracle (nanocurrency-web tools.verifyBlock)", () => {
  it("2-of-3 Pedersen DKG signs open, send, receive, and change blocks verified by tools.verifyBlock across all subsets", () => {
    const { keyPackages, publicKeyPackage } = setupDkg(2, 3);
    const groupAddr = publicKeyPackage.groupAddress;
    const groupPubKey = publicKeyPackage.groupPublicKey.toUpperCase();

    const blockSpecs = [
      {
        label: "open",
        previous: ZERO_PREV,
        representative: KNOWN_REP,
        balance: "1000000000000000000000000000000",
        link: SAMPLE_HASH,
      },
      {
        label: "send",
        previous: "1".repeat(64),
        representative: KNOWN_REP,
        balance: "500000000000000000000000000000",
        link: KNOWN_REP,
      },
      {
        label: "receive",
        previous: "2".repeat(64),
        representative: KNOWN_REP,
        balance: "750000000000000000000000000000",
        link: "3".repeat(64),
      },
      {
        label: "change",
        previous: "4".repeat(64),
        representative: groupAddr,
        balance: "750000000000000000000000000000",
        link: ZERO_PREV,
      },
    ];

    const subsets: [number, number][] = [
      [0, 1], // {1, 2}
      [1, 2], // {2, 3}
      [0, 2], // {1, 3}
    ];

    for (const spec of blockSpecs) {
      const prepared = prepareNanoStateBlock({
        account: groupAddr,
        previous: spec.previous,
        representative: spec.representative,
        balance: spec.balance,
        link: spec.link,
      });

      for (const [a, b] of subsets) {
        const frostSig = thresholdSign(
          [keyPackages[a], keyPackages[b]],
          publicKeyPackage,
          prepared.message,
          spec.label === "send" // verify commitment ordering independence
        );
        const signed = finalizeNanoStateBlock(prepared, frostSig);

        // Local verifier
        expect(verifySignedNanoStateBlock(signed)).toBe(true);

        // Independent Nano L1 oracle (nanocurrency-web)
        const oracleValid = tools.verifyBlock(groupPubKey, {
          type: "state",
          account: signed.account,
          previous: signed.previous,
          representative: signed.representative,
          balance: signed.balance,
          link: signed.link,
          signature: signed.signature,
          work: "",
        });
        expect(oracleValid).toBe(true);
      }
    }
  });

  it("3-of-5 Pedersen DKG signs Nano state block with subset {1,3,5} verified by tools.verifyBlock", () => {
    const { keyPackages, publicKeyPackage } = setupDkg(3, 5);
    const prepared = prepareNanoStateBlock({
      account: publicKeyPackage.groupAddress,
      previous: ZERO_PREV,
      representative: KNOWN_REP,
      balance: "4200000000000000000000000000000",
      link: "B".repeat(64),
    });

    const frostSig = thresholdSign(
      [keyPackages[0], keyPackages[2], keyPackages[4]],
      publicKeyPackage,
      prepared.message
    );
    const signed = finalizeNanoStateBlock(prepared, frostSig);

    expect(verifySignedNanoStateBlock(signed)).toBe(true);
    expect(
      tools.verifyBlock(publicKeyPackage.groupPublicKey.toUpperCase(), {
        ...signed,
        work: "",
      })
    ).toBe(true);

    // Tampered balance must be rejected by both verifiers.
    const tampered = { ...signed, balance: "4200000000000000000000000000001" };
    expect(verifySignedNanoStateBlock(tampered)).toBe(false);
    expect(
      tools.verifyBlock(publicKeyPackage.groupPublicKey.toUpperCase(), {
        ...tampered,
        work: "",
      })
    ).toBe(false);
  });
});

describe("Signing security invariants & negative cases", () => {
  it("burns nonces before validation so reuse is impossible even after forced error", () => {
    const { keyPackages } = setupDkg(2, 3);
    const r1a = signRound1(keyPackages[0]);
    const r1b = signRound1(keyPackages[1]);
    expect(JSON.stringify(r1a.nonces)).toContain("REDACTED");

    // Force an error with insufficient commitments (only 1 for threshold 2).
    expect(() =>
      signRound2({
        keyPackage: keyPackages[0],
        nonces: r1a.nonces,
        commitments: [r1a.commitments],
        message: new Uint8Array(32),
      })
    ).toThrow(FrostError);

    expect(r1a.nonces.isConsumed).toBe(true);

    // Subsequent valid attempt with same nonce MUST fail with NONCE_ALREADY_CONSUMED.
    expect(() =>
      signRound2({
        keyPackage: keyPackages[0],
        nonces: r1a.nonces,
        commitments: [r1a.commitments, r1b.commitments],
        message: new Uint8Array(32),
      })
    ).toThrow(/already been consumed/i);
  });

  it("rejects tampered own commitment and blames bad partial signature share", () => {
    const { keyPackages, publicKeyPackage } = setupDkg(2, 3);
    const msg = new TextEncoder().encode("escrow-release-tx");
    const r1a = signRound1(keyPackages[0]);
    const r1b = signRound1(keyPackages[1]);
    const commitments = [r1a.commitments, r1b.commitments];

    // Tamper participant 1's commitment in signing request.
    const r1c = signRound1(keyPackages[0]);
    expect(() =>
      signRound2({
        keyPackage: keyPackages[0],
        nonces: r1a.nonces,
        commitments: [r1c.commitments, r1b.commitments],
        message: msg,
      })
    ).toThrow(/does not match generated nonces/i);

    // Valid signing followed by corrupting participant 2's partial signature share.
    const r1a2 = signRound1(keyPackages[0]);
    const r1b2 = signRound1(keyPackages[1]);
    const com2 = [r1a2.commitments, r1b2.commitments];
    const s1 = signRound2({
      keyPackage: keyPackages[0],
      nonces: r1a2.nonces,
      commitments: com2,
      message: msg,
    });
    const s2 = signRound2({
      keyPackage: keyPackages[1],
      nonces: r1b2.nonces,
      commitments: com2,
      message: msg,
    });
    const badS2 = {
      ...s2,
      share: scalarToHex(modL(hexToScalar(s2.share) + 1n)),
    };

    try {
      aggregateSignatures({
        publicKeyPackage,
        commitments: com2,
        signatureShares: [s1, badS2],
        message: msg,
      });
      expect.unreachable("Expected FrostBlameError");
    } catch (err) {
      expect(err).toBeInstanceOf(FrostBlameError);
      expect((err as FrostBlameError).culpritId).toBe(2);
    }
  });

  it("rejects aggregation with fewer than threshold signers", () => {
    const { keyPackages, publicKeyPackage } = setupDkg(2, 3);
    const msg = new Uint8Array(32).fill(7);
    const r1 = signRound1(keyPackages[0]);
    expect(() =>
      aggregateSignatures({
        publicKeyPackage,
        commitments: [r1.commitments],
        signatureShares: [{ id: 1, share: scalarToHex(1n) }],
        message: msg,
      })
    ).toThrow(/between 2 and 3/i);
    expect(verifyNanoSignature(publicKeyPackage.groupPublicKey, "0".repeat(128), msg)).toBe(false);
  });

  it("rejects leading-zero balances, mutated prepared blocks, missing hash, and invalid work", () => {
    const { keyPackages, publicKeyPackage } = setupDkg(2, 3);
    expect(() =>
      prepareNanoStateBlock({
        account: publicKeyPackage.groupAddress,
        previous: ZERO_PREV,
        representative: KNOWN_REP,
        balance: "001000",
        link: SAMPLE_HASH,
      })
    ).toThrow(FrostError);

    const prepared = prepareNanoStateBlock({
      account: publicKeyPackage.groupAddress,
      previous: ZERO_PREV,
      representative: KNOWN_REP,
      balance: "1000",
      link: SAMPLE_HASH,
    });
    const frostSig = thresholdSign(
      [keyPackages[0], keyPackages[1]],
      publicKeyPackage,
      prepared.message
    );

    expect(() =>
      finalizeNanoStateBlock(
        {
          ...prepared,
          block: { ...prepared.block, balance: "1001" },
        },
        frostSig
      )
    ).toThrow(/does not match recomputed/i);

    const signed = finalizeNanoStateBlock(prepared, frostSig);
    expect(verifySignedNanoStateBlock({ ...signed, hash: "" })).toBe(false);
    expect(verifySignedNanoStateBlock({ ...signed, work: "BAD" })).toBe(false);
  });
});
