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
import { abffFrom, classK, classT, EdgeRejected, edgeName, edgeValue, equalBytes, gcmDecrypt, gcmEncrypt, reachable, type AbffScheme } from './abff';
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
  /** The epoch-0 key of `to` that `from` derived BEFORE the change equals the authority's epoch-0 key. */
  readonly oldKeyHeld: boolean;
  /**
   * Per class, with the SAME k0: did it derive `to`'s key before the change, and does it after?
   * Computed by running the derivation with each class's own key, not read off the poset.
   */
  readonly routes: readonly { readonly before: boolean; readonly after: boolean }[];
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
  const held = derive(M, diff.before, from, old.K[from], to);
  const oldKeyHeld = held.ok && held.key === old.K[to];
  const reaches = (t: readonly bigint[], K: readonly bigint[], c: number): boolean => {
    const d = derive(M, t, c, K[c], to);
    return d.ok && d.key === K[to];
  };
  const routes = P.names.map((_, c) => ({ before: reaches(diff.before, old.K, c), after: reaches(diff.after, same.K, c) }));
  return { ...diff, P: Q, sameK0StillDerives, exponent: attempt.ok ? attempt.exponent : null, newK0StillDerives, reissuedWithNewK0: P.names.length, oldKeyHeld, routes };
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

/**
 * Key epochs: `to`'s data key before the change (epoch 0) and after it (epoch 1), one
 * AES-256-GCM record under each, and whether the ex-member's keys open them. A change
 * re-keys the future; it does not erase a key already derived or re-encrypt old data.
 */
export interface EpochRecords {
  readonly key0: Uint8Array;
  readonly key1: Uint8Array;
  /** The ex-member's key for `to` from before the change (null: it never had one). */
  readonly held: Uint8Array | null;
  /** nonce (12 bytes) ‖ AES-256-GCM(key_e, nonce, plaintext_e, AAD = "epoch e"). */
  readonly record0: Uint8Array;
  readonly record1: Uint8Array;
  readonly plaintext0: string;
  readonly plaintext1: string;
  /** Each decided by decrypting the record with every key the ex-member holds. */
  readonly oldReadable: boolean;
  readonly newReadable: boolean;
}

const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const epochAad = (e: number): Uint8Array => utf8(`epoch ${e}`);

async function seal(key: Uint8Array, e: number, text: string, random: RandomBytes): Promise<Uint8Array> {
  const nonce = random(12);
  const ct = await gcmEncrypt(key, nonce, utf8(text), epochAad(e));
  const out = new Uint8Array(12 + ct.length);
  out.set(nonce);
  out.set(ct, 12);
  return out;
}

/** True when some key in `keys` opens the record and returns the expected text. */
export async function opens(keys: readonly Uint8Array[], record: Uint8Array, e: number, text: string): Promise<boolean> {
  for (const k of keys) {
    try {
      const pt = await gcmDecrypt(k, record.subarray(0, 12), record.subarray(12), epochAad(e));
      if (new TextDecoder().decode(pt) === text) return true;
    } catch (err) {
      if (!(err instanceof EdgeRejected)) throw err;
    }
  }
  return false;
}

export interface AbffRevocation extends AbffChange {
  /** Classes relabelled: `to` and everything below it in the new poset. */
  readonly relabelled: number[];
  /** The revoked class, using everything it could derive before, reaches `to`'s new key. */
  readonly exMemberStillDerives: boolean;
  /** `to`'s remaining parents still derive its new key. */
  readonly othersStillDerive: boolean;
  /**
   * Per class: did it reach `to`'s key before the change, and does it reach the new key
   * after? Each computed by walking the public edges from the class's own t.
   */
  readonly routes: readonly { readonly before: boolean; readonly after: boolean }[];
  readonly epochs: EpochRecords;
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
  const reachesKey = async (sc: AbffScheme, c: number): Promise<boolean> => {
    if (c === to) return true;
    const k = (await reachable(sc.pub, new Map([[c, sc.t[c]]]))).get(to)?.k;
    return !!k && equalBytes(k, sc.k[to]);
  };
  const routes: { before: boolean; after: boolean }[] = [];
  for (let c = 0; c < s.P.names.length; c++) routes.push({ before: await reachesKey(s, c), after: await reachesKey(rebuilt, c) });
  // Epoch records: one under the old key of `to`, one under the new.
  const plaintext0 = `${s.P.names[to]} record written in epoch 0`;
  const plaintext1 = `${s.P.names[to]} record written in epoch 1`;
  const record0 = await seal(s.k[to], 0, plaintext0, random);
  const record1 = await seal(rebuilt.k[to], 1, plaintext1, random);
  const held = before.get(to)?.k ?? null;
  const exKeys = [held, after.get(to)?.k].filter((k): k is Uint8Array => !!k);
  const epochs: EpochRecords = {
    key0: s.k[to], key1: rebuilt.k[to], held, record0, record1, plaintext0, plaintext1,
    oldReadable: await opens(exKeys, record0, 0, plaintext0),
    newReadable: await opens(exKeys, record1, 1, plaintext1),
  };
  return { scheme: rebuilt, ...change, relabelled, exMemberStillDerives, othersStillDerive, routes, epochs };
}
