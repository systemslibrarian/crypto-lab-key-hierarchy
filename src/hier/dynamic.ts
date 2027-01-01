/**
 * Changing the hierarchy after keys are out: adding a class, revoking an edge.
 * Both schemes, computed — which keys change, which secrets must be handed out
 * again, how many public values change, and whether the class that lost access can
 * still derive with what it already holds.
 *
 * Akl–Taylor (primes): a new t assignment is computed for the new poset. Keys are
 * k0^{t}, so every class whose t changes needs a new key from the authority.
 * Atallah et al. §6: adding a node adds its edges; deleting an edge relabels the
 * descendants of its head (same S, new ℓ, so new t and k) and recomputes the edge
 * values around them. No secret S is redistributed.
 */
import { aklKeys, derive } from './akl';
import { randomUnit } from './bigmath';
import { abffFrom, classK, classT, edgeName, edgeValue, equalBytes, reachable, type AbffScheme } from './abff';
import { descendants, primeAssignment, withClass, withoutEdge, type Poset } from './poset';
import type { RandomBytes } from '../rng';

export interface AklChange {
  readonly before: readonly bigint[];
  readonly after: readonly bigint[];
  /** Classes that existed before and whose t (hence key) changed. */
  readonly changed: number[];
  /** Keys the authority must hand out again (changed classes, plus any new class). */
  readonly reissued: number;
}

function aklDiff(before: readonly bigint[], after: readonly bigint[]): AklChange {
  const changed = before.map((_t, i) => i).filter((i) => before[i] !== after[i]);
  return { before, after, changed, reissued: changed.length + (after.length - before.length) };
}

export function aklAddClass(P: Poset, primes: readonly bigint[], name: string, parent: number, prime: bigint): AklChange & { P: Poset } {
  const Q = withClass(P, name, parent);
  return { ...aklDiff(primeAssignment(P, primes), primeAssignment(Q, [...primes, prime])), P: Q };
}

export interface AklRevocation extends AklChange {
  readonly P: Poset;
  /** With the SAME k0: the revoked class's old key, raised to t'_to / t_from, equals the new key of `to`. */
  readonly sameK0StillDerives: boolean;
  readonly exponent: bigint | null;
  /** With a fresh k0 (every key re-issued): the old key no longer derives it. */
  readonly newK0StillDerives: boolean;
  readonly reissuedWithNewK0: number;
}

export function aklRevokeEdge(P: Poset, primes: readonly bigint[], from: number, to: number, M: bigint, k0: bigint, random: RandomBytes): AklRevocation {
  const Q = withoutEdge(P, from, to);
  const diff = aklDiff(primeAssignment(P, primes), primeAssignment(Q, primes));
  const old = aklKeys(M, k0, diff.before);
  const same = aklKeys(M, k0, diff.after);
  // The ex-member uses ONLY what it was given before the change: its old key and its old t.
  const mixed = [...diff.after];
  mixed[from] = diff.before[from];
  const attempt = derive(M, mixed, from, old.K[from], to);
  const sameK0StillDerives = attempt.ok && attempt.key === same.K[to];
  const fresh = aklKeys(M, randomUnit(M, random), diff.after);
  const newK0StillDerives = attempt.ok && attempt.key === fresh.K[to];
  return { ...diff, P: Q, sameK0StillDerives, exponent: attempt.ok ? attempt.exponent : null, newK0StillDerives, reissuedWithNewK0: P.names.length };
}

export interface AbffChange {
  readonly scheme: AbffScheme;
  /** Existing classes whose data key k changed. */
  readonly keysChanged: number[];
  /** Existing classes whose secret S must be handed out again. */
  readonly secretsRedistributed: number;
  /** Public values added, changed or removed (labels and edge values). */
  readonly publicChanged: number;
}

function abffDiff(a: AbffScheme, b: AbffScheme): Omit<AbffChange, 'scheme'> {
  const n = a.P.names.length;
  const keysChanged = Array.from({ length: n }, (_, i) => i).filter((i) => !equalBytes(a.k[i], b.k[i]));
  const secretsRedistributed = Array.from({ length: n }, (_, i) => i).filter((i) => !equalBytes(a.S[i], b.S[i])).length;
  let publicChanged = 0;
  for (let i = 0; i < b.pub.labels.length; i++) if (i >= n || !equalBytes(a.pub.labels[i], b.pub.labels[i])) publicChanged++;
  const names = new Set([...a.pub.edges.keys(), ...b.pub.edges.keys()]);
  for (const e of names) {
    const x = a.pub.edges.get(e);
    const y = b.pub.edges.get(e);
    if (!x || !y || !equalBytes(x, y)) publicChanged++;
  }
  return { keysChanged, secretsRedistributed, publicChanged };
}

export async function abffAddClass(s: AbffScheme, name: string, parent: number, random: RandomBytes): Promise<AbffChange> {
  const Q = withClass(s.P, name, parent);
  const j = s.P.names.length;
  const S = random(32);
  const label = random(16);
  const tj = await classT(S, label);
  const kj = await classK(S, label);
  const edges = new Map(s.pub.edges);
  edges.set(edgeName(parent, j), await edgeValue(s.t[parent], s.pub.labels[parent], label, tj, kj, random(12)));
  const next: AbffScheme = { P: Q, S: [...s.S, S], t: [...s.t, tj], k: [...s.k, kj], pub: { labels: [...s.pub.labels, label], edges } };
  return { scheme: next, ...abffDiff(s, next) };
}

export interface AbffRevocation extends AbffChange {
  /** Classes relabelled: `to` and everything below it in the new poset. */
  readonly relabelled: number[];
  /** The revoked class, using everything it could derive before, reaches `to`'s new key. */
  readonly exMemberStillDerives: boolean;
  /** `to`'s remaining parents still derive its new key. */
  readonly othersStillDerive: boolean;
}

export async function abffRevokeEdge(s: AbffScheme, from: number, to: number, random: RandomBytes): Promise<AbffRevocation> {
  const Q = withoutEdge(s.P, from, to);
  const relabelled = [...descendants(Q, to)].sort((a, b) => a - b);
  const labels = s.pub.labels.map((l, i) => (relabelled.includes(i) ? random(16) : l));
  const keep = new Set(relabelled);
  // Same S for everyone; new labels for the relabelled classes; fresh edge nonces only
  // where an edge touches a relabelled class (every other edge value is kept as is).
  const rebuilt = await abffFrom(Q, s.S, labels, (i, j) => (keep.has(i) || keep.has(j) ? random(12) : s.pub.edges.get(edgeName(i, j))!.subarray(0, 12)));
  const change = abffDiff(s, rebuilt);
  // The ex-member holds its own t and every t it could derive BEFORE the change.
  const before = await reachable(s.pub, new Map([[from, s.t[from]]]));
  const known = new Map([...before].map(([c, v]) => [c, v.t]));
  const after = await reachable(rebuilt.pub, known);
  // What it reaches now — or already held from before, if that key did not change.
  const got = after.get(to)?.k ?? before.get(to)?.k;
  const exMemberStillDerives = !!got && equalBytes(got, rebuilt.k[to]);
  const parents = Q.names.map((_, i) => i).filter((i) => Q.children[i].includes(to));
  let othersStillDerive = parents.length > 0;
  for (const p of parents) {
    const r = await reachable(rebuilt.pub, new Map([[p, rebuilt.t[p]]]));
    const k = r.get(to)?.k;
    othersStillDerive &&= !!k && equalBytes(k, rebuilt.k[to]);
  }
  return { scheme: rebuilt, ...change, relabelled, exMemberStillDerives, othersStillDerive };
}
