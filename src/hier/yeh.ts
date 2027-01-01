/**
 * Yeh's RSA-based time-bound hierarchical key assignment scheme (ACM CIKM 2005),
 * implemented exactly as Ateniese, De Santis, Ferrara and Masucci describe it in
 * their Figure 3 (ACM CCS 2006; full version §4.2), and their collusion attack.
 *
 * Hierarchy (their Figure 4): two classes u and v above a shared class w. Here
 * u = Sports, v = Business, w = Front page — an article-subscription service, the
 * setting of Yeh's title. Time periods are weeks 1..T.
 *
 *   n = p·q; e_c public, d_c = e_c⁻¹ mod φ(n) secret, for each class c;
 *   g_t public, h_t = g_t⁻¹ mod φ(n) secret, for each period t;
 *   k_c = k0^{Π_{x ∈ A_c} d_x} mod n   (A_c: the classes c may read, c included);
 *   a subscriber to c for the weeks λ holds s_{c,λ} = k_c^{Π_{r ∈ λ} h_r};
 *   the key of class c in week t is k_{c,t} = k_c^{h_t};
 *   Der: k_{x,t} = s_{c,λ}^{Π_{w ∈ A_c ∖ A_x} e_w · Π_{r ∈ λ, r ≠ t} g_r}.
 */
import { gcd, egcd, modInverse, modPow, randomPrime, randomUnit, rsaModulus } from './bigmath';
import type { RandomBytes } from '../rng';

export const YEH_CLASSES = ['u', 'v', 'w'] as const;
export type YehClass = (typeof YEH_CLASSES)[number];
export const YEH_NAMES: Readonly<Record<YehClass, string>> = { u: 'Sports', v: 'Business', w: 'Front page' };
/** A_c: the classes c may read, c included. */
export const ACCESS: Readonly<Record<YehClass, readonly YehClass[]>> = { u: ['u', 'w'], v: ['v', 'w'], w: ['w'] };
export const PERIODS = 4;

export interface YehPublic {
  readonly n: bigint;
  readonly e: Readonly<Record<YehClass, bigint>>;
  /** g[t] for t = 1..PERIODS (g[0] unused). */
  readonly g: readonly bigint[];
}

export interface YehAuthority {
  readonly pub: YehPublic;
  readonly p: bigint;
  readonly q: bigint;
  readonly phi: bigint;
  readonly d: Readonly<Record<YehClass, bigint>>;
  readonly h: readonly bigint[];
  readonly k0: bigint;
  readonly k: Readonly<Record<YehClass, bigint>>;
}

const prodMod = (xs: readonly bigint[], m: bigint): bigint => xs.reduce((a, x) => (a * x) % m, 1n);

/** Build the scheme from given parameters (used by the KAT and by `setupYeh`). */
export function yehFrom(p: bigint, q: bigint, e: Record<YehClass, bigint>, g: readonly bigint[], k0: bigint): YehAuthority {
  const n = p * q;
  const phi = (p - 1n) * (q - 1n);
  const d = { u: modInverse(e.u, phi), v: modInverse(e.v, phi), w: modInverse(e.w, phi) };
  const h = g.map((x, t) => (t === 0 ? 0n : modInverse(x, phi)));
  const k = { u: 0n, v: 0n, w: 0n };
  for (const c of YEH_CLASSES) k[c] = modPow(k0, prodMod(ACCESS[c].map((x) => d[x]), phi), n);
  return { pub: { n, e: { ...e }, g: [...g] }, p, q, phi, d, h, k0, k };
}

/**
 * Fresh parameters: an RSA modulus of `bits` bits, and 32-bit primes for every e_c and
 * g_t, all distinct and coprime to φ(n) — so gcd(e_u, g_t) = 1, the precondition of
 * the basic attack. (Ateniese et al.'s general case, gcd > 1, is not built.)
 */
// [extension] point: the general case of the attack (δ = gcd(e_u, g_t′) > 1) would draw shared factors here.
export const setupYeh = (bits: number, random: RandomBytes): YehAuthority => {
  const { p, q } = rsaModulus(bits, random);
  return yehOn(p, q, random);
};

/** Fresh exponents and k0 over a given modulus (the page reuses exhibit 01's). */
export function yehOn(p: bigint, q: bigint, random: RandomBytes): YehAuthority {
  const phi = (p - 1n) * (q - 1n);
  const used = new Set<bigint>();
  const draw = (): bigint => {
    for (;;) {
      const x = randomPrime(32, random);
      if (!used.has(x) && gcd(x, phi) === 1n) {
        used.add(x);
        return x;
      }
    }
  };
  const e = { u: draw(), v: draw(), w: draw() };
  const g = [0n, ...Array.from({ length: PERIODS }, draw)];
  return yehFrom(p, q, e, g, randomUnit(p * q, random));
}

/** s_{c,λ}: what the authority gives a subscriber to class c for the weeks λ. */
export const privateInfo = (a: YehAuthority, c: YehClass, lambda: readonly number[]): bigint =>
  modPow(a.k[c], prodMod(lambda.map((r) => a.h[r]), a.phi), a.pub.n);

/** k_{c,t}: the authority's key for class c in week t. */
export const authorityKey = (a: YehAuthority, c: YehClass, t: number): bigint => modPow(a.k[c], a.h[t], a.pub.n);

export interface Subscriber {
  readonly name: string;
  readonly cls: YehClass;
  readonly lambda: readonly number[];
  readonly s: bigint;
}

export type YehDerivation = { ok: true; key: bigint } | { ok: false; reason: string };

/** Der, with only public values and the subscriber's own s. Refused outside the subscription. */
export function der(pub: YehPublic, sub: Subscriber, target: YehClass, t: number): YehDerivation {
  if (!ACCESS[sub.cls].includes(target)) return { ok: false, reason: `${YEH_NAMES[sub.cls]} does not include ${YEH_NAMES[target]}` };
  if (!sub.lambda.includes(t)) return { ok: false, reason: `week ${t} is outside weeks ${sub.lambda.join('–')}` };
  const classPart = ACCESS[sub.cls].filter((w) => !ACCESS[target].includes(w)).map((w) => pub.e[w]);
  const timePart = sub.lambda.filter((r) => r !== t).map((r) => pub.g[r]);
  const exponent = [...classPart, ...timePart].reduce((a, x) => a * x, 1n);
  return { ok: true, key: modPow(sub.s, exponent, pub.n) };
}

export interface YehCheck {
  readonly who: string;
  readonly cls: YehClass;
  readonly t: number;
  readonly entitled: boolean;
  readonly derived: boolean;
  readonly ok: boolean;
}

/** Every (class, week) for one subscriber: Der run, compared with the authority's key. */
export function subscriberChecks(a: YehAuthority, sub: Subscriber): YehCheck[] {
  const out: YehCheck[] = [];
  for (const c of YEH_CLASSES) for (let t = 1; t <= PERIODS; t++) {
    const entitled = ACCESS[sub.cls].includes(c) && sub.lambda.includes(t);
    const r = der(a.pub, sub, c, t);
    const derived = r.ok && r.key === authorityKey(a, c, t);
    out.push({ who: sub.name, cls: c, t, entitled, derived, ok: derived === entitled });
  }
  return out;
}

export interface YehCollusion {
  readonly beta: bigint;
  readonly alpha: bigint;
  /** β^{e_u} = α^{g_{t3}}: the relation Lemma 4.10 needs. */
  readonly relationHolds: boolean;
  readonly a: bigint;
  readonly b: bigint;
  readonly gamma: bigint;
  /** γ^{e_u} = α. */
  readonly rootHolds: boolean;
  /** γ^{g_{t2}}: the claimed k_{u,t3}. */
  readonly key: bigint;
}

export const COLLUSION_SHAPE_MESSAGE = 'The basic attack needs A in u for weeks (t2 − 1, t2) and B in v for weeks (t2, t3).';

/**
 * Ateniese et al. §4.2, basic case: A subscribes to u for (t1, t2), B to v for
 * (t2, t3), gcd(e_u, g_{t3}) = 1. Only public values and the two subscribers' s.
 */
export function collude(pub: YehPublic, A: Subscriber, B: Subscriber): YehCollusion {
  if (A.cls !== 'u' || B.cls !== 'v' || A.lambda.length !== 2 || B.lambda.length !== 2 || A.lambda[1] !== B.lambda[0]) throw new RangeError(COLLUSION_SHAPE_MESSAGE);
  const t2 = B.lambda[0];
  const t3 = B.lambda[1];
  const n = pub.n;
  const dA = der(pub, A, 'u', t2);
  if (!dA.ok) throw new Error(dA.reason);
  const beta = dA.key; // k_{u,t2} = k0^{d_u d_w h_t2}
  const alpha = modPow(B.s, pub.e.v, n); // s_{v,(t2,t3)}^{e_v} = k0^{d_w h_t2 h_t3}
  const relationHolds = modPow(beta, pub.e.u, n) === modPow(alpha, pub.g[t3], n);
  const { g: delta, x: a, y: b } = egcd(pub.e.u, pub.g[t3]); // a·e_u + b·g_t3 = δ
  if (delta !== 1n) throw new RangeError('gcd(e_u, g_t3) ≠ 1: the basic attack does not apply');
  const gamma = (modPow(beta, b, n) * modPow(alpha, a, n)) % n; // Lemma 4.10: γ = β^b·α^a
  const rootHolds = modPow(gamma, pub.e.u, n) === alpha;
  return { beta, alpha, relationHolds, a, b, gamma, rootHolds, key: modPow(gamma, pub.g[t2], n) };
}
