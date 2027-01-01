import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { buffered, cryptoBytes, DEFAULT_RANDOM, randomInt, wilson } from './rng';
import { seededBytes } from './testing/seeded';

describe('Randomness (batch requirement 3)', () => {
  it('the shipped default source is crypto.getRandomValues', () => {
    expect(DEFAULT_RANDOM).toBe(cryptoBytes);
    const spy = vi.spyOn(crypto, 'getRandomValues');
    expect(DEFAULT_RANDOM(70_000)).toHaveLength(70_000);
    expect(spy).toHaveBeenCalledTimes(2);
    spy.mockRestore();
  });
  it('no UI module, no scheme module and not main.ts imports the seeded test generator or Math.random', () => {
    const dir = join(__dirname, 'ui');
    for (const f of readdirSync(dir)) expect(readFileSync(join(dir, f), 'utf8')).not.toMatch(/testing\/seeded|Math\.random/);
    for (const f of ['main.ts', 'challenge/hier-game.ts', 'hier/bigmath.ts', 'hier/akl.ts', 'hier/yeh.ts', 'hier/abff.ts', 'hier/dynamic.ts']) expect(readFileSync(join(__dirname, f), 'utf8')).not.toMatch(/testing\/seeded|Math\.random/);
  });
  it('randomInt is uniform on small ranges without modulo bias and refuses bad bounds', () => {
    const random = seededBytes(3);
    const counts = new Array(6).fill(0);
    for (let i = 0; i < 6000; i++) counts[randomInt(6, random)]++;
    expect(counts.every((c) => c > 800 && c < 1200)).toBe(true);
    expect(() => randomInt(0, random)).toThrow();
    expect(randomInt(1, random)).toBe(0);
  });
  it('buffered serves the source’s bytes in order', () => {
    const b = buffered(seededBytes(5), 16);
    const direct = seededBytes(5)(32);
    expect([...b(10), ...b(6)]).toEqual([...direct.slice(0, 16)]);
  });
});

describe('Intervals', () => {
  it('Wilson: 5 of 100 → [0.0215, 0.1118] (textbook value)', () => {
    const r = wilson(5, 100);
    expect(r.lo).toBeCloseTo(0.0215, 4);
    expect(r.hi).toBeCloseTo(0.1118, 4);
  });
  it('Wilson stays inside [0, 1] at the edges', () => {
    expect(wilson(0, 10).lo).toBe(0);
    expect(wilson(10, 10).hi).toBe(1);
  });
});
