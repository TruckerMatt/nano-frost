import {
  confirmGroupKey,
  createKeyConfirmation,
  dkgFinalize,
  dkgRound1,
  dkgRound2,
  exportPendingKey,
  generateCeremonyId,
  generateIdentityKeypair,
  type DkgRound2SharePackage,
  type IdentityKeypair,
  type PendingGroupKey,
} from "../src/index.js";

export function makeIdentities(n: number): { keys: IdentityKeypair[]; pinned: Record<string, string> } {
  const keys = Array.from({ length: n }, () => generateIdentityKeypair());
  return { keys, pinned: Object.fromEntries(keys.map((k, i) => [String(i + 1), k.publicKey])) };
}

/** Exchanges key confirmations between all participants and releases every key. */
export function confirmAll(pending: PendingGroupKey[]) {
  const ids = makeIdentities(pending.length);
  const confirmations = pending.map((p) => {
    exportPendingKey(p);
    return createKeyConfirmation({ pending: p, identityPrivateKey: ids.keys[p.id - 1].privateKey });
  });
  return pending.map((p) =>
    confirmGroupKey({ pending: p, confirmations, identityPublicKeys: ids.pinned })
  );
}

/** Runs an honest DKG up to (not including) the confirmation step. */
export function runDkgToPending(threshold: number, maxSigners: number, ceremonyId = generateCeremonyId()) {
  const r1 = Array.from({ length: maxSigners }, (_, i) =>
    dkgRound1({ id: i + 1, threshold, maxSigners, ceremonyId })
  );
  const r1Pkgs = r1.map((x) => x.round1Package);
  const others = (id: number) => r1Pkgs.filter((p) => p.id !== id);
  const r2 = r1.map((x) => dkgRound2(x.secretPackage, others(x.round1Package.id)));
  const pending = r2.map((x, idx) => {
    const id = idx + 1;
    const received: DkgRound2SharePackage[] = r2
      .filter((_, j) => j !== idx)
      .map((peer) => peer.outboundShares[String(id)]);
    return dkgFinalize(x.secretPackage, others(id), received);
  });
  return { ceremonyId, r1, r1Pkgs, r2, pending };
}

export function runFullDkg(threshold: number, maxSigners: number) {
  const run = runDkgToPending(threshold, maxSigners);
  return { ...run, finalized: confirmAll(run.pending) };
}
