import { describe, expect, it } from "vitest";
import {
  CURVE_ORDER,
  FIELD_PRIME,
  FrostBlameError,
  FrostError,
  SecretShareValue,
  decodePointStrict,
  dkgFinalize,
  dkgRound1,
  dkgRound2,
  encodePointHex,
  exportKeyPackage,
  hexToBytes,
  hexToScalar,
  importKeyPackage,
  lagrangeCoefficient,
  leBytesToScalar,
  modInverse,
  modL,
  randomScalar,
  scalarMulBase,
  scalarToHex,
  scalarToLeBytes,
  trustedDealerKeygen,
} from "../src/index.js";
import type { DkgRound1Package, DkgRound2SharePackage } from "../src/index.js";

function runFullDkg(threshold: number, maxSigners: number) {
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
  return { r1, r1Pkgs, r2, finalized };
}

function flipLastByteHex(hex: string): string {
  const b = hexToBytes(hex);
  b[b.length - 1] ^= 0x01;
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

describe("Ed25519 scalar & point strictness", () => {
  it("inverts scalars mod L and rejects zero", () => {
    const s = randomScalar();
    expect(modL(s * modInverse(s))).toBe(1n);
    expect(() => modInverse(0n)).toThrow(FrostError);
  });

  it("rejects non-canonical scalars >= L", () => {
    const LBytes = new Uint8Array(32);
    let tmp = CURVE_ORDER;
    for (let i = 0; i < 32; i++) {
      LBytes[i] = Number(tmp & 0xffn);
      tmp >>= 8n;
    }
    expect(() => leBytesToScalar(LBytes)).toThrow(/NON_CANONICAL|strictly less/i);
  });

  it("rejects identity, negative zero, non-canonical y >= p, and small-order points", () => {
    // Identity (0, 1) compressed = 01 00...00
    const identity = new Uint8Array(32);
    identity[0] = 0x01;
    expect(() => decodePointStrict(identity)).toThrow(FrostError);

    // Negative zero (sign=1, y=0)
    const negZero = new Uint8Array(32);
    negZero[31] = 0x80;
    expect(() => decodePointStrict(negZero)).toThrow(FrostError);

    // Non-canonical y = p (= 2^255 - 19)
    const pBytes = new Uint8Array(32);
    let p = FIELD_PRIME;
    for (let i = 0; i < 32; i++) {
      pBytes[i] = Number(p & 0xffn);
      p >>= 8n;
    }
    expect(() => decodePointStrict(pBytes)).toThrow(/canonical/i);

    // Known order-8 small-order point on Ed25519: (y = 0, sign = 0) has order 4?
    // (0, -1) = ed 00..00 with high bit = 0xec... actually y = -1 = p-1 has order 2!
    const order2 = new Uint8Array(32);
    let pm1 = FIELD_PRIME - 1n;
    for (let i = 0; i < 32; i++) {
      order2[i] = Number(pm1 & 0xffn);
      pm1 >>= 8n;
    }
    expect(() => decodePointStrict(order2)).toThrow(/prime-order|small/i);
  });

  it("reconstructs secret scalar via Lagrange interpolation for any subset", () => {
    const secret = randomScalar();
    const dealer = trustedDealerKeygen({
      threshold: 3,
      maxSigners: 5,
      existingSecretScalar: scalarToHex(secret),
    });

    const subset = [1, 3, 5];
    let reconstructed = 0n;
    for (const id of subset) {
      const share = hexToScalar(dealer.keyPackages[String(id)].signingShare.exportHex());
      const lambda = lagrangeCoefficient(id, subset);
      reconstructed = modL(reconstructed + modL(lambda * share));
    }
    expect(reconstructed).toBe(secret);
    expect(dealer.publicKeyPackage.groupPublicKey).toBe(encodePointHex(scalarMulBase(secret)));
  });

  it("redacts SecretShareValue in JSON and wipes bytes on zeroize", () => {
    const sv = new SecretShareValue(scalarToLeBytes(42n));
    expect(JSON.stringify({ s: sv })).toBe('{"s":"[REDACTED]"}');
    expect(String(sv)).toContain("REDACTED");
    sv.zeroize();
    expect(() => sv.toBytes()).toThrow(FrostError);
  });
});

describe("Trusted dealer and 2-round Pedersen DKG", () => {
  it("runs exportKeyPackage / importKeyPackage round-trip and rejects tampering or group key substitution", () => {
    const dealer = trustedDealerKeygen({ threshold: 2, maxSigners: 3 });
    const other = trustedDealerKeygen({ threshold: 2, maxSigners: 3 });
    const exported = exportKeyPackage(dealer.keyPackages["1"]);
    const imported = importKeyPackage(exported, dealer.publicKeyPackage);
    expect(imported.groupAddress).toBe(dealer.publicKeyPackage.groupAddress);
    expect(imported.verifyingShare).toBe(dealer.keyPackages["1"].verifyingShare);

    expect(() =>
      importKeyPackage({
        ...exported,
        signingShareHex: scalarToHex(modL(hexToScalar(exported.signingShareHex) + 1n)),
      })
    ).toThrow(FrostError);

    expect(() => importKeyPackage(exported, other.publicKeyPackage)).toThrow(/MISMATCH|does not match/i);
  });

  it("rejects non-canonical existingSecretScalar >= L as Uint8Array and binds DKG PoK to ceremonyId", () => {
    const LBytes = new Uint8Array(32);
    let tmp = CURVE_ORDER;
    for (let i = 0; i < 32; i++) {
      LBytes[i] = Number(tmp & 0xffn);
      tmp >>= 8n;
    }
    expect(() =>
      trustedDealerKeygen({ threshold: 2, maxSigners: 3, existingSecretScalar: LBytes })
    ).toThrow(FrostError);

    const r1 = [1, 2, 3].map((id) =>
      dkgRound1({ id, threshold: 2, maxSigners: 3, ceremonyId: "session-A" })
    );
    const r1Pkgs = r1.map((x) => x.round1Package);
    expect(() =>
      dkgRound2(
        r1[0].secretPackage,
        r1Pkgs.filter((p) => p.id !== 1),
        "session-B"
      )
    ).toThrow(FrostBlameError);
  });

  it("completes 2-of-3 and 3-of-5 Pedersen DKG with matching group keys across all participants", () => {
    for (const [t, n] of [
      [2, 3],
      [3, 5],
    ] as const) {
      const { finalized } = runFullDkg(t, n);
      const expectedPub = finalized[0].publicKeyPackage.groupPublicKey;
      const expectedAddr = finalized[0].publicKeyPackage.groupAddress;
      expect(expectedAddr.startsWith("nano_")).toBe(true);
      for (const f of finalized) {
        expect(f.publicKeyPackage.groupPublicKey).toBe(expectedPub);
        expect(f.publicKeyPackage.groupAddress).toBe(expectedAddr);
      }
      // Verify Lagrange interpolation of shares matches group public key Y.
      const subset = Array.from({ length: t }, (_, i) => i + 1);
      let s = 0n;
      for (const id of subset) {
        const si = hexToScalar(finalized[id - 1].keyPackage.signingShare.exportHex());
        s = modL(s + modL(lagrangeCoefficient(id, subset) * si));
      }
      expect(encodePointHex(scalarMulBase(s))).toBe(expectedPub);
    }
  });

  it("zeroes secret polynomial coefficients after DKG round 2", () => {
    const r1 = [1, 2, 3].map((id) => dkgRound1({ id, threshold: 2, maxSigners: 3 }));
    const r1Pkgs = r1.map((x) => x.round1Package);
    expect(JSON.stringify(r1[0].secretPackage)).toContain("REDACTED");
    dkgRound2(
      r1[0].secretPackage,
      r1Pkgs.filter((p) => p.id !== 1)
    );
    expect(() => r1[0].secretPackage.coefficients[0].toBytes()).toThrow(FrostError);
  });

  it("attributes bad PoK, bad commitment count, and bad VSS share via FrostBlameError", () => {
    // Bad PoK from participant 2
    const r1 = [1, 2, 3].map((id) => dkgRound1({ id, threshold: 2, maxSigners: 3 }));
    const badPkg: DkgRound1Package = {
      ...r1[1].round1Package,
      proofOfKnowledge: {
        ...r1[1].round1Package.proofOfKnowledge,
        z: flipLastByteHex(r1[1].round1Package.proofOfKnowledge.z),
      },
    };
    try {
      dkgRound2(r1[0].secretPackage, [badPkg, r1[2].round1Package]);
      expect.unreachable("Should have thrown FrostBlameError");
    } catch (err) {
      expect(err).toBeInstanceOf(FrostBlameError);
      expect((err as FrostBlameError).culpritId).toBe(2);
    }

    // Bad commitment count from participant 3
    const r1b = [1, 2, 3].map((id) => dkgRound1({ id, threshold: 2, maxSigners: 3 }));
    const shortPkg: DkgRound1Package = {
      ...r1b[2].round1Package,
      commitments: [r1b[2].round1Package.commitments[0]],
    };
    try {
      dkgRound2(r1b[0].secretPackage, [r1b[1].round1Package, shortPkg]);
      expect.unreachable("Should have thrown FrostBlameError");
    } catch (err) {
      expect(err).toBeInstanceOf(FrostBlameError);
      expect((err as FrostBlameError).culpritId).toBe(3);
    }

    // Bad VSS share from participant 3 in finalize
    const r1c = [1, 2, 3].map((id) => dkgRound1({ id, threshold: 2, maxSigners: 3 }));
    const r1cPkgs = r1c.map((x) => x.round1Package);
    const r2c = r1c.map((x) =>
      dkgRound2(
        x.secretPackage,
        r1cPkgs.filter((p) => p.id !== x.round1Package.id)
      )
    );
    const tamperedShare: DkgRound2SharePackage = {
      ...r2c[2].outboundShares["1"],
      share: scalarToHex(modL(hexToScalar(r2c[2].outboundShares["1"].share) + 1n)),
    };
    try {
      dkgFinalize(
        r2c[0].secretPackage,
        [r1cPkgs[1], r1cPkgs[2]],
        [r2c[1].outboundShares["1"], tamperedShare]
      );
      expect.unreachable("Should have thrown FrostBlameError");
    } catch (err) {
      expect(err).toBeInstanceOf(FrostBlameError);
      expect((err as FrostBlameError).culpritId).toBe(3);
    }
  });
});
