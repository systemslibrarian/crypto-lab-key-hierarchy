/**
 * Shared browser/Python fixtures: games the page dealt (fresh moduli and
 * assignments), the view the worked program and the control saw, their answers and
 * whether they won; and the paper's Fig. 1 / Fig. 2 values over the toy modulus
 * 3233 (brief A, B). The Python kit replays the views through its own programs and
 * must give the same answers, and its own assignment code must give the same t and K.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXERCISES, createHierGame, type ExerciseId } from './hier-game';
import { control, worked } from './strategies';
import { aklKeys } from '../hier/akl';
import { FIG1, FIG2_PRIMES, primeAssignment, SIX } from '../hier/poset';
import { seededBytes } from '../testing/seeded';

const FILE = resolve('python/fixtures/cases.json');

async function record(id: ExerciseId, strategy: typeof worked, seed: number) {
  const game = await createHierGame(id, seededBytes(seed));
  let view: unknown;
  const oracle = { collude: async () => (view = await game.oracles.collude([])) };
  const answer = await strategy(oracle);
  return { view, answer: answer.key, won: (await game.finish(answer)).won };
}

describe('shared browser/Python fixtures', () => {
  it('cases.json: dealt games, the view each program saw, its answer and the outcome; the toy Akl–Taylor example', async () => {
    const t2 = primeAssignment(SIX, FIG2_PRIMES);
    const akl = { M: 3233, k0: 7, fig1: { t: FIG1.map(Number), K: aklKeys(3233n, 7n, FIG1).K.map(Number) }, fig2: { primes: FIG2_PRIMES.map(Number), t: t2.map(Number), K: aklKeys(3233n, 7n, t2).K.map(Number) } };
    if (process.env.WRITE_FIXTURES) {
      const cases = [];
      for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
        // ad-hoc-any: seeds 6 and 7 are games the gcd route wins, seed 1 one it loses.
        for (const seed of id === 'ad-hoc-any' ? [1, 6, 7] : [1, 2, 3]) {
          const w = await record(id, worked, seed);
          const c = await record(id, control, seed);
          cases.push({ exercise: id, seed, worked: w, control: c });
        }
      }
      writeFileSync(FILE, `${JSON.stringify({ akl, cases }, null, 1)}\n`);
    }
    const data = JSON.parse(readFileSync(FILE, 'utf8')) as { akl: typeof akl; cases: { exercise: ExerciseId; worked: { view: unknown; answer: string; won: boolean }; control: { view: unknown; answer: string; won: boolean } }[] };
    expect(data.akl).toEqual(akl);
    expect(data.akl.fig1.K).toEqual([7, 49, 343, 2401, 1261, 2534]);
    expect(data.cases).toHaveLength(9);
    for (const c of data.cases) {
      const replay = { collude: async () => c.worked.view };
      expect((await worked(replay)).key, c.exercise).toBe(c.worked.answer);
      expect(c.control.won).toBe(false);
    }
    expect(data.cases.map((c) => c.worked.won)).toEqual([true, true, true, false, true, true, false, false, false]);
  });
});
