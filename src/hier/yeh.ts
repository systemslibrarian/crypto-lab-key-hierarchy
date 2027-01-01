/**
 * Yeh's RSA-based time-bound hierarchical key assignment scheme (ACM CIKM 2005, §2),
 * and Ateniese, De Santis, Ferrara and Masucci's collusion attack on it (ACM CCS 2006;
 * full version §4.2, Fig. 3, Lemma 4.10). Checked against Yeh's own paper: the
 * formulas below are his, in Ateniese et al.'s letters (k0 for Yeh's a, λ for his
 * interval [t1, t2]).
 *
 * Hierarchy (Ateniese et al.'s Figure 4): two classes u and v above a shared class w.
 * Here u = Sports, v = Business, w = Front page — an article-subscription service, the
 * setting of Yeh's title. Time periods are weeks 1..T.
 *
 *   n = p·q; e_c public, d_c = e_c⁻¹ mod φ(n) secret, for each class c;
 *   g_t public, h_t = g_t⁻¹ mod φ(n) secret, for each period t;
 *   k_c = k0^{Π_{x ∈ A_c} d_x} mod n   (A_c: the classes c may read, c included — Yeh's C_k ⪯ C_c);
 *   a subscriber to c for the weeks λ holds s_{c,λ} = k_c^{Π_{r ∈ λ} h_r};
 *   the key of class c in week t is k_{c,t} = k_c^{h_t};
 *   Der: k_{x,t} = s_{c,λ}^{Π_{w ∈ A_c ∖ A_x} e_w · Π_{r ∈ λ, r ≠ t} g_r}.
 *
 * λ is a list of weeks. Yeh (2005) gives each user an interval, and the page only
 * deals intervals; his 2008 journal version (IPL 105) gives a set T of periods instead,
 * with the same formulas, and nothing here needs λ to be contiguous.
 *
 * The generic helpers (`yehScheme`, `derExponent`, `eRoot`) take any hierarchy; the unit
 * tests run them on Yeh's own six-class example.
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

/** A hierarchy for Yeh's scheme: each class with the classes it may read, itself included (Yeh's C_k ⪯ C_i). */
export type YehAccess = Readonly<Record<string, readonly string[]>>;

export interface YehScheme {
  readonly n: bigint;
  readonly phi: bigint;
  readonly d: Readonly<Record<string, bigint>>;
  /** h[t] for t = 1..z (h[0] unused). */
  readonly h: readonly bigint[];
  /** Yeh's class keys K_i = a^{Π d_k over C_k ⪯ C_i} mod n. */
  readonly k: Readonly<Record<string, bigint>>;
}

/** Yeh 2005 §2, steps 1–4, over any hierarchy: d_c = e_c⁻¹ and h_t = g_t⁻¹ mod φ(n), and the class keys. */
export function yehScheme(access: YehAccess, p: bigint, q: bigint, e: Readonly<Record<string, bigint>>, g: readonly bigint[], k0: bigint): YehScheme {
  const n = p * q;
  const phi = (p - 1n) * (q - 1n);
  const d: Record<string, bigint> = {};
  for (const c of Object.keys(access)) d[c] = modInverse(e[c], phi);
  const h = g.map((x, t) => (t === 0 ? 0n : modInverse(x, phi)));
  const k: Record<string, bigint> = {};
  for (const c of Object.keys(access)) k[c] = modPow(k0, prodMod(access[c].map((x) => d[x]), phi), n);
  return { n, phi, d, h, k };
}

/**
 * Der's exponent (Yeh 2005 §2): Π e_k over the classes C_k ⪯ C_cls with C_k ⋠ C_target, times
 * Π g_y over the subscriber's periods other than t.
 */
export function derExponent(access: YehAccess, e: Readonly<Record<string, bigint>>, g: readonly bigint[], cls: string, periods: readonly number[], target: string, t: number): bigint {
  const classPart = access[cls].filter((w) => !access[target].includes(w)).map((w) => e[w]);
  const timePart = periods.filter((r) => r !== t).map((r) => g[r]);
  return [...classPart, ...timePart].reduce((a, x) => a * x, 1n);
}

/**
 * The root step of Ateniese et al.'s Lemma 4.10: from β and α with β^E = α^G (mod n) and
 * gcd(E, G) = 1, γ = β^b·α^a, where a·E + b·G = 1, is the E-th root of α. No secret is used.
 */
export function eRoot(beta: bigint, E: bigint, alpha: bigint, G: bigint, n: bigint): { a: bigint; b: bigint; gamma: bigint } {
  const { g: delta, x: a, y: b } = egcd(E, G); // a·E + b·G = δ
  if (delta !== 1n) throw new RangeError('gcd(e_u, g_t3) ≠ 1: the basic attack does not apply');
  return { a, b, gamma: (modPow(beta, b, n) * modPow(alpha, a, n)) % n };
}

/** Build the scheme from given parameters (used by the KAT and by `setupYeh`). */
export function yehFrom(p: bigint, q: bigint, e: Record<YehClass, bigint>, g: readonly bigint[], k0: bigint): YehAuthority {
  const { n, phi, d, h, k } = yehScheme(ACCESS, p, q, e, g, k0);
  return { pub: { n, e: { ...e }, g: [...g] }, p, q, phi, d: d as Record<YehClass, bigint>, h, k0, k: k as Record<YehClass, bigint> };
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
  return { ok: true, key: modPow(sub.s, derExponent(ACCESS, pub.e, pub.g, sub.cls, sub.lambda, target, t), pub.n) };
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
 * The two weeks of each need not be adjacent: with Yeh's 2008 sets of periods, A for
 * {t1, t2} and B for {t2, t3} give k_{u,t3} the same way.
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
  const { a, b, gamma } = eRoot(beta, pub.e.u, alpha, pub.g[t3], n); // Lemma 4.10: γ = β^b·α^a
  const rootHolds = modPow(gamma, pub.e.u, n) === alpha;
  return { beta, alpha, relationHolds, a, b, gamma, rootHolds, key: modPow(gamma, pub.g[t2], n) };
}
