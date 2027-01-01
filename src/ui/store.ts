/**
 * The page's shared RSA modulus. Exhibits 01–03 and 05 all work over one modulus,
 * generated in the page from crypto.getRandomValues (src/hier/bigmath.ts); a new
 * one can be drawn from exhibit 01. Listeners re-render when it changes.
 */
import { rsaModulusAsync, type RsaModulus } from '../hier/bigmath';
import { DEFAULT_RANDOM } from '../rng';

export const DEFAULT_BITS = 2048;
let current: Promise<RsaModulus> | null = null;
let currentBits = DEFAULT_BITS;
let generation = 0;
const listeners = new Set<() => void>();

export const modulusBits = (): number => currentBits;
export const modulusGeneration = (): number => generation;

export function getModulus(): Promise<RsaModulus> {
  current ??= rsaModulusAsync(currentBits, DEFAULT_RANDOM);
  return current;
}

/** Draw a new modulus of `bits` bits; every exhibit that listens re-renders over it. */
export function newModulus(bits: number): Promise<RsaModulus> {
  currentBits = bits;
  generation++;
  current = rsaModulusAsync(bits, DEFAULT_RANDOM);
  void current.then(() => listeners.forEach((f) => f()));
  return current;
}

export function onModulusChange(f: () => void): void {
  listeners.add(f);
}
