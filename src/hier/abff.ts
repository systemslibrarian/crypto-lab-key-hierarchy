/**
 * Atallah, Blanton, Fazio and Frikken's extended scheme (ACM TISSEC 2009, §5):
 * keys derived along the hierarchy's edges with a pseudorandom function and
 * public "edge tokens", instead of exponents.
 *
 *   per class i: secret S_i (32 bytes), public label ℓ_i (16 bytes);
 *     t_i = HMAC-SHA-256(S_i, 0x00 ‖ ℓ_i)    (what i uses to walk down)
 *     k_i = HMAC-SHA-256(S_i, 0x01 ‖ ℓ_i)    (i's data key)
 *   per edge i → j (i may read j):
 *     r_ij = HMAC-SHA-256(t_i, ℓ_j)
 *     y_ij = nonce (12 bytes) ‖ AES-256-GCM_{r_ij}(nonce, t_j ‖ k_j, AAD = ℓ_i ‖ ℓ_j)
 *
 * F is HMAC-SHA-256 (RFC 2104) and Enc is AES-256-GCM (NIST SP 800-38D), both from
 * WebCrypto. A class holding t_i decrypts the public y on each edge below it in
 * turn. A tampered edge fails GCM authentication and derivation stops (invariant 5).
 */
import { assertPoset, path, type Poset } from './poset';
import type { RandomBytes } from '../rng';

export const concat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};
export const toHex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export const fromHex = (s: string): Uint8Array => new Uint8Array((s.match(/../g) ?? []).map((x) => parseInt(x, 16)));
export const equalBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

// WebCrypto's BufferSource typing wants an ArrayBuffer-backed view; copy to be safe.
const buf = (b: Uint8Array): ArrayBuffer => b.slice().buffer as ArrayBuffer;

export async function hmacSha256(key: Uint8Array, msg: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey('raw', buf(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, buf(msg)));
}

export async function gcmEncrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey('raw', buf(key), 'AES-GCM', false, ['encrypt']);
  return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: buf(nonce), additionalData: buf(aad), tagLength: 128 }, k, buf(plaintext)));
}

export class EdgeRejected extends Error {}

/** AES-256-GCM decryption; an authentication failure becomes EdgeRejected. */
export async function gcmDecrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey('raw', buf(key), 'AES-GCM', false, ['decrypt']);
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf(nonce), additionalData: buf(aad), tagLength: 128 }, k, buf(ciphertext)));
  } catch {
    throw new EdgeRejected('the edge value failed AES-GCM authentication');
  }
}

const TAG_T = Uint8Array.of(0x00);
const TAG_K = Uint8Array.of(0x01);

export const classT = (S: Uint8Array, label: Uint8Array): Promise<Uint8Array> => hmacSha256(S, concat(TAG_T, label));
export const classK = (S: Uint8Array, label: Uint8Array): Promise<Uint8Array> => hmacSha256(S, concat(TAG_K, label));

export const edgeKey = (key: string): [number, number] => key.split('>').map(Number) as [number, number];
export const edgeName = (i: number, j: number): string => `${i}>${j}`;

export interface AbffPublic {
  readonly labels: readonly Uint8Array[];
  /** y_ij keyed "i>j". */
  readonly edges: ReadonlyMap<string, Uint8Array>;
}

export interface AbffScheme {
  readonly P: Poset;
  readonly S: readonly Uint8Array[];
  readonly t: readonly Uint8Array[];
  readonly k: readonly Uint8Array[];
  readonly pub: AbffPublic;
}

/** y_ij for one edge, from t_i, ℓ_i, ℓ_j and the child's (t_j, k_j). */
export async function edgeValue(ti: Uint8Array, li: Uint8Array, lj: Uint8Array, tj: Uint8Array, kj: Uint8Array, nonce: Uint8Array): Promise<Uint8Array> {
  const r = await hmacSha256(ti, lj);
  return concat(nonce, await gcmEncrypt(r, nonce, concat(tj, kj), concat(li, lj)));
}

/** Build the scheme from given secrets and labels; `nonce(i, j)` supplies each edge's nonce. */
export async function abffFrom(P: Poset, S: readonly Uint8Array[], labels: readonly Uint8Array[], nonce: (i: number, j: number) => Uint8Array): Promise<AbffScheme> {
  assertPoset(P);
  const t = await Promise.all(P.names.map((_, i) => classT(S[i], labels[i])));
  const k = await Promise.all(P.names.map((_, i) => classK(S[i], labels[i])));
  const edges = new Map<string, Uint8Array>();
  for (const [i, cs] of P.children.entries()) for (const j of cs) edges.set(edgeName(i, j), await edgeValue(t[i], labels[i], labels[j], t[j], k[j], nonce(i, j)));
  return { P, S: [...S], t, k, pub: { labels: [...labels], edges } };
}

export const setupAbff = (P: Poset, random: RandomBytes): Promise<AbffScheme> =>
  abffFrom(P, P.names.map(() => random(32)), P.names.map(() => random(16)), () => random(12));

/** One edge walked: decrypt y_ij with r_ij = F(t_i, ℓ_j); returns (t_j, k_j). Throws EdgeRejected. */
export async function walkEdge(pub: AbffPublic, i: number, j: number, ti: Uint8Array): Promise<{ r: Uint8Array; tj: Uint8Array; kj: Uint8Array }> {
  const y = pub.edges.get(edgeName(i, j));
  if (!y) throw new EdgeRejected(`there is no public edge value for ${i} → ${j}`);
  const r = await hmacSha256(ti, pub.labels[j]);
  const pt = await gcmDecrypt(r, y.subarray(0, 12), y.subarray(12), concat(pub.labels[i], pub.labels[j]));
  return { r, tj: pt.subarray(0, 32), kj: pt.subarray(32, 64) };
}

export interface AbffStep { readonly from: number; readonly to: number; readonly r: Uint8Array; readonly t: Uint8Array; readonly k: Uint8Array }
export type AbffDerivation = { ok: true; steps: AbffStep[]; key: Uint8Array } | { ok: false; reason: string; steps: AbffStep[] };

/**
 * Class `from`, holding its t, derives class `to`'s key by walking the shortest
 * downward path. Only public values and t_from are used.
 */
// [extension] point: Atallah et al.'s shortcut edges would shorten this walk to a constant number of steps.
export async function deriveAbff(P: Poset, pub: AbffPublic, from: number, tFrom: Uint8Array, kFrom: Uint8Array, to: number): Promise<AbffDerivation> {
  if (from === to) return { ok: true, steps: [], key: kFrom };
  const route = path(P, from, to);
  if (!route) return { ok: false, reason: `no edge leads from ${P.names[from]} down to ${P.names[to]}`, steps: [] };
  const steps: AbffStep[] = [];
  let t = tFrom;
  for (let s = 0; s + 1 < route.length; s++) {
    try {
      const { r, tj, kj } = await walkEdge(pub, route[s], route[s + 1], t);
      steps.push({ from: route[s], to: route[s + 1], r, t: tj, k: kj });
      t = tj;
    } catch (e) {
      return { ok: false, reason: (e as Error).message, steps };
    }
  }
  return { ok: true, steps, key: steps[steps.length - 1].k };
}

/**
 * What a coalition can reach: start from the t values it holds and try EVERY public
 * edge with every t known so far (not just the poset's intended paths) until nothing
 * new decrypts. Returns the classes whose k the coalition ends up holding.
 */
export async function reachable(pub: AbffPublic, known: ReadonlyMap<number, Uint8Array>): Promise<Map<number, { t: Uint8Array; k: Uint8Array | null }>> {
  const have = new Map<number, { t: Uint8Array; k: Uint8Array | null }>([...known].map(([c, t]) => [c, { t, k: null }]));
  let grew = true;
  while (grew) {
    grew = false;
    for (const [name] of pub.edges) {
      const [i, j] = edgeKey(name);
      if (have.get(j)?.k) continue;
      for (const [, hx] of [...have]) {
        try {
          const { tj, kj } = await walkEdge(pub, i, j, hx.t);
          have.set(j, { t: tj, k: kj });
          grew = true;
          break;
        } catch {
          /* this t does not open this edge */
        }
      }
    }
  }
  return have;
}
