/**
 * Exact big-integer arithmetic for the lab: modular powers (negative exponents by
 * inverse), the extended Euclidean algorithm, Miller–Rabin and RSA moduli.
 *
 * Written out here rather than taken from a library because it IS the subject: the
 * coalition attack is nothing but extended Euclid and modular powers, and a reader
 * should be able to read every line of it. Integers are bigint throughout; byte
 * strings are big-endian.
 */
import type { RandomBytes } from '../rng';

export const mod = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;

/** g = gcd(a, b) ≥ 0 and Bézout coefficients x, y with a·x + b·y = g. */
export function egcd(a: bigint, b: bigint): { g: bigint; x: bigint; y: bigint } {
  let [r0, r1] = [a, b];
  let [x0, x1] = [1n, 0n];
  let [y0, y1] = [0n, 1n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [x0, x1] = [x1, x0 - q * x1];
    [y0, y1] = [y1, y0 - q * y1];
  }
  if (r0 < 0n) return { g: -r0, x: -x0, y: -y0 };
  return { g: r0, x: x0, y: y0 };
}

export const gcd = (a: bigint, b: bigint): bigint => egcd(a, b).g;

/**
 * gcd of a list and coefficients c with Σ c_i·xs_i = g, by folding extended Euclid
 * (Akl–Taylor, proof of Proposition 2; MacKinnon et al. §II restate it).
 */
export function egcdMany(xs: readonly bigint[]): { g: bigint; coeffs: bigint[] } {
  if (xs.length === 0) throw new RangeError('egcdMany needs at least one number');
  let g = xs[0];
  let coeffs = [1n];
  for (let i = 1; i < xs.length; i++) {
    const e = egcd(g, xs[i]);
    coeffs = [...coeffs.map((c) => c * e.x), e.y];
    g = e.g;
  }
  if (g < 0n) return { g: -g, coeffs: coeffs.map((c) => -c) };
  return { g, coeffs };
}

export class NotInvertible extends Error {}

/** a⁻¹ mod m; throws NotInvertible when gcd(a, m) ≠ 1. The result is checked. */
export function modInverse(a: bigint, m: bigint): bigint {
  const e = egcd(mod(a, m), m);
  if (e.g !== 1n) throw new NotInvertible(`${a} has no inverse modulo the modulus (they share the factor ${e.g})`);
  const inv = mod(e.x, m);
  if (mod(inv * mod(a, m), m) !== 1n) throw new NotInvertible('inverse check failed');
  return inv;
}

/** b^e mod m by square-and-multiply; a negative e uses b⁻¹ (invariant 4). */
export function modPow(b: bigint, e: bigint, m: bigint): bigint {
  if (m === 1n) return 0n;
  let base = mod(b, m);
  let exp = e;
  if (exp < 0n) {
    base = modInverse(base, m);
    exp = -exp;
  }
  let r = 1n;
  while (exp > 0n) {
    if (exp & 1n) r = (r * base) % m;
    base = (base * base) % m;
    exp >>= 1n;
  }
  return r;
}

export const bytesToBig = (b: Uint8Array): bigint => {
  let x = 0n;
  for (const byte of b) x = (x << 8n) | BigInt(byte);
  return x;
};

export const bitLength = (x: bigint): number => (x === 0n ? 0 : x.toString(2).length);

/** A uniform integer in [0, n) by rejection on bitLength(n) random bits. */
export function randomBelow(n: bigint, random: RandomBytes): bigint {
  if (n < 1n) throw new RangeError('randomBelow needs n ≥ 1');
  const bits = bitLength(n - 1n) || 1;
  const bytes = Math.ceil(bits / 8);
  const mask = (1n << BigInt(bits)) - 1n;
  for (;;) {
    const x = bytesToBig(random(bytes)) & mask;
    if (x < n) return x;
  }
}

/** A uniform integer in [lo, hi). */
export const randomRange = (lo: bigint, hi: bigint, random: RandomBytes): bigint => lo + randomBelow(hi - lo, random);

const SMALL_PRIMES: readonly bigint[] = (() => {
  const out: bigint[] = [];
  for (let n = 3; out.length < 200; n += 2) if (out.every((p) => BigInt(n) % p !== 0n)) out.push(BigInt(n));
  return [2n, ...out];
})();

/**
 * Miller–Rabin with `rounds` random bases (40 by default: error below 4^-40 for a
 * random candidate), after trial division by the first 201 primes.
 */
export function isProbablePrime(n: bigint, random: RandomBytes, rounds = 40): boolean {
  if (n < 2n) return false;
  for (const p of SMALL_PRIMES) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }
  let d = n - 1n;
  let s = 0;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    s++;
  }
  witness: for (let i = 0; i < rounds; i++) {
    const a = randomRange(2n, n - 1n, random);
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    for (let r = 1; r < s; r++) {
      x = (x * x) % n;
      if (x === n - 1n) continue witness;
    }
    return false;
  }
  return true;
}

/** A random prime of exactly `bits` bits whose top two bits are set (so p·q has 2·bits bits). */
export function randomPrime(bits: number, random: RandomBytes): bigint {
  if (bits < 8) throw new RangeError('randomPrime needs at least 8 bits');
  const top = (1n << BigInt(bits - 1)) | (1n << BigInt(bits - 2));
  for (;;) {
    const c = (randomBelow(1n << BigInt(bits), random) | top | 1n);
    if (isProbablePrime(c, random)) return c;
  }
}

export interface RsaModulus {
  readonly n: bigint;
  readonly p: bigint;
  readonly q: bigint;
}

/** n = p·q with p ≠ q random primes of bits/2 bits each; n has exactly `bits` bits. */
export function rsaModulus(bits: number, random: RandomBytes): RsaModulus {
  if (bits % 2 !== 0 || bits < 32) throw new RangeError('rsaModulus needs an even bit length of at least 32');
  const p = randomPrime(bits / 2, random);
  let q = randomPrime(bits / 2, random);
  while (q === p) q = randomPrime(bits / 2, random);
  return { n: p * q, p, q };
}

/** The same, yielding to the event loop between the two primes so the page can paint "Generating…". */
export async function rsaModulusAsync(bits: number, random: RandomBytes): Promise<RsaModulus> {
  const pause = (): Promise<void> => new Promise((r) => setTimeout(r, 0));
  await pause();
  const p = randomPrime(bits / 2, random);
  await pause();
  let q = randomPrime(bits / 2, random);
  while (q === p) q = randomPrime(bits / 2, random);
  return { n: p * q, p, q };
}

/** A unit of Z_n chosen uniformly from [2, n − 1) with gcd(x, n) = 1. */
export function randomUnit(n: bigint, random: RandomBytes): bigint {
  for (;;) {
    const x = randomRange(2n, n - 1n, random);
    if (gcd(x, n) === 1n) return x;
  }
}

export const hexOf = (x: bigint): string => x.toString(16);

/** A long number shortened for tables: first 10 and last 6 hex digits. */
export function abbrev(x: bigint): string {
  const s = x.toString(16);
  return s.length <= 20 ? s : `${s.slice(0, 10)}…${s.slice(-6)}`;
}
