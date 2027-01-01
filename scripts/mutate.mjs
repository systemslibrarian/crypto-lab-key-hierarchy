#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: 'the derivation exponent inverted: t_from / t_to instead of t_to / t_from',
    file: 'src/hier/akl.ts',
    anchor: '  const exponent = t[to] / t[from];',
    replace: '  const exponent = t[from] / t[to];',
    owner: UNIT('a higher class derives a lower key as K^{t_to / t_from}; upward is refused as a non-integer quotient'),
  },
  {
    id: 'M02', what: 'the coalition multiplies its keys with the Bézout coefficients’ signs flipped',
    file: 'src/hier/collusion.ts',
    anchor: '  const kg = members.reduce((acc, m, i) => (acc * modPow(m.key, coeffs[i], M)) % M, 1n);',
    replace: '  const kg = members.reduce((acc, m, i) => (acc * modPow(m.key, -coeffs[i], M)) % M, 1n);',
    owner: CLAIM('the negative claim: every class check passes and Payroll + Lab compute the Director’s key'),
  },
  {
    id: 'M03', what: 'condition (b) takes the smallest outsider t instead of their gcd',
    file: 'src/hier/akl.ts',
    anchor: '    const g = outsiders.length ? egcdMany(outsiders.map((j) => t[j])).g : 0n;',
    replace: '    const g = outsiders.length ? egcdMany([outsiders.map((j) => t[j]).reduce((a, b) => (b < a ? b : a))]).g : 0n;',
    owner: UNIT('condition (b): fails on Fig. 1 for Director, Finance, Research and Audit'),
  },
  {
    id: 'M04', what: 'the prime assignment multiplies the primes of the classes below instead of not below',
    file: 'src/hier/poset.ts',
    anchor: '    return primes.reduce((acc, p, j) => (d.has(j) ? acc : acc * p), 1n);',
    replace: '    return primes.reduce((acc, p, j) => (d.has(j) ? acc * p : acc), 1n);',
    owner: CLAIM('keys down, never up: every key and derivation recomputed with BigInt outside the page'),
  },
  {
    id: 'M05', what: 'Yeh: h_t is g_t itself, not its inverse modulo φ(n)',
    file: 'src/hier/yeh.ts',
    anchor: '  const h = g.map((x, t) => (t === 0 ? 0n : modInverse(x, phi)));',
    replace: '  const h = g.map((x, t) => (t === 0 ? 0n : x));',
    owner: CLAIM('keys that expire: Ateniese et al.’s attack re-derived from the published p and q'),
  },
  {
    id: 'M06', what: 'the attack raises γ to g_t3 instead of g_t2',
    file: 'src/hier/yeh.ts',
    anchor: '  return { beta, alpha, relationHolds, a, b, gamma, rootHolds, key: modPow(gamma, pub.g[t2], n) };',
    replace: '  return { beta, alpha, relationHolds, a, b, gamma, rootHolds, key: modPow(gamma, pub.g[t3], n) };',
    owner: CLAIM('keys that expire: Ateniese et al.’s attack re-derived from the published p and q'),
  },
  {
    id: 'M07', what: 'Yeh’s Der keeps the target’s own e in the class part of the exponent',
    file: 'src/hier/yeh.ts',
    anchor: '  const classPart = access[cls].filter((w) => !access[target].includes(w)).map((w) => e[w]);',
    replace: '  const classPart = access[cls].filter((w) => !access[target].includes(w) || w === target).map((w) => e[w]);',
    owner: CLAIM('keys that expire: Ateniese et al.’s attack re-derived from the published p and q'),
  },
  {
    id: 'M08', what: 'HMAC domain labels swapped: t is computed with 0x01, the tag for k',
    file: 'src/hier/abff.ts',
    anchor: 'const TAG_T = Uint8Array.of(0x00);',
    replace: 'const TAG_T = Uint8Array.of(0x01);',
    owner: CLAIM('edge tokens: every HMAC and AES-GCM step re-derived with node:crypto'),
  },
  {
    id: 'M09', what: 'the edge walk drops the associated data ℓ_i ‖ ℓ_j on decryption',
    file: 'src/hier/abff.ts',
    anchor: '  const pt = await gcmDecrypt(r, y.subarray(0, 12), y.subarray(12), concat(pub.labels[i], pub.labels[j]));',
    replace: '  const pt = await gcmDecrypt(r, y.subarray(0, 12), y.subarray(12), concat(pub.labels[i]));',
    owner: CLAIM('edge tokens: every HMAC and AES-GCM step re-derived with node:crypto'),
  },
  {
    id: 'M10', what: 'the edge walk keys r with the parent’s label instead of the child’s',
    file: 'src/hier/abff.ts',
    anchor: '  const r = await hmacSha256(ti, pub.labels[j]);',
    replace: '  const r = await hmacSha256(ti, pub.labels[i]);',
    owner: CLAIM('edge tokens: every HMAC and AES-GCM step re-derived with node:crypto'),
  },
  {
    id: 'M11', what: 'revoking an edge skips the relabelling: the revoked class keeps the key',
    file: 'src/hier/dynamic.ts',
    anchor: '  const labels = s.pub.labels.map((l, i) => (relabelled.includes(i) ? random(16) : l));',
    replace: '  const labels = s.pub.labels.map((l, i) => (relabelled.includes(i) && i < 0 ? random(16) : l));',
    owner: CLAIM('adding and revoking: the new t recomputed and the revocation outcome repeated outside the page'),
  },
  {
    id: 'M12', what: 'the canonical assignment starts each chain at p² instead of p',
    file: 'src/hier/poset.ts',
    anchor: '    n[i] = primes[c] ** BigInt(m + 1);',
    replace: '    n[i] = primes[c] ** BigInt(m + 2);',
    owner: CLAIM('two classes, one key: the grid re-derived'),
  },
  {
    id: 'M13', what: 'Miller–Rabin never rejects: every odd candidate passes',
    file: 'src/hier/bigmath.ts',
    anchor: '      if (x === n - 1n) continue witness;\n    }\n    return false;',
    replace: '      if (x === n - 1n) continue witness;\n    }\n    continue witness;',
    owner: UNIT('Miller–Rabin: known primes, Carmichael numbers and a Mersenne composite'),
  },
  {
    id: 'M14', what: 'a member who may read the target alone is accepted as a coalition',
    file: 'src/hier/collusion.ts',
    anchor: '  const alone = members.find((m) => descendants(P, m.cls).has(target));',
    replace: '  const alone = members.find((m) => descendants(P, m.cls).has(target) && m.cls < 0);',
    owner: UNIT('FAIL-CLOSED: fewer than two classes, a repeated class, or a member who may read the target alone'),
  },
  {
    id: 'M15', what: 'the derived key shown is off by one (display)',
    file: 'src/ui/keysPanel.ts',
    anchor: "bigCode(r.key, 'kd-derived')",
    replace: "bigCode(r.key + 1n, 'kd-derived')",
    owner: CLAIM('keys down, never up: every key and derivation recomputed with BigInt outside the page'),
  },
  {
    id: 'M16', what: 'negative-claim statement removed from the fixture (§4.1d bite, assertion 3)',
    file: 'src/ui/collusionPanel.ts',
    anchor: "      exposed && allGreen ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What the single-class checks do NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',\n",
    replace: '',
    owner: CLAIM('the negative claim: every class check passes and Payroll + Lab compute the Director’s key'),
  },
  {
    id: 'M17', what: 'a check inside the fixture not enforced (§4.1d bite, assertion 2)',
    file: 'src/ui/collusionPanel.ts',
    anchor: '      enforced: true,\n',
    replace: '      enforced: false,\n',
    owner: CLAIM('the negative claim: every class check passes and Payroll + Lab compute the Director’s key'),
  },
  {
    id: 'M18', what: 'gate bite: muted text token darkened below 4.5:1',
    file: 'src/style.css',
    anchor: '--text-dim: #b3bdc8;',
    replace: '--text-dim: #4a525c;',
    owner: A11Y,
  },
  {
    id: 'M19', what: 'review H1: the ex-member is handed the epoch-1 key, so the new record opens',
    file: 'src/hier/dynamic.ts',
    anchor: '  const exKeys = [held, after.get(to)?.k].filter((k): k is Uint8Array => !!k);',
    replace: '  const exKeys = [held, after.get(to)?.k, rebuilt.k[to]].filter((k): k is Uint8Array => !!k);',
    owner: CLAIM('review H1: key epochs and routes after revoking Finance → Audit'),
  },
  {
    id: 'M20', what: 'review H1: routes after the change walked on the OLD public values',
    file: 'src/hier/dynamic.ts',
    anchor: '  for (let c = 0; c < s.P.names.length; c++) routes.push({ before: await reachesKey(s, c), after: await reachesKey(rebuilt, c) });',
    replace: '  for (let c = 0; c < s.P.names.length; c++) routes.push({ before: await reachesKey(s, c), after: await reachesKey(s, c) });',
    owner: CLAIM('review H1: key epochs and routes after revoking Finance → Audit'),
  },
  {
    id: 'M21', what: 'review H1: Akl–Taylor’s pre-change Audit key derived with the NEW t (oldKeyHeld wrong)',
    file: 'src/hier/dynamic.ts',
    anchor: '  const held = derive(M, diff.before, from, old.K[from], to);',
    replace: '  const held = derive(M, diff.after, from, old.K[from], to);',
    owner: UNIT('review H1: deleting Finance → Audit removes only Finance’s route'),
  },
  {
    id: 'M22', what: 'review H2: a cycle is not refused',
    file: 'src/hier/poset.ts',
    anchor: '      if (state[c] === 1) throw new MalformedPoset(`the edges make a cycle through ${P.names[c]}: not a partial order`);',
    replace: '      if (state[c] === 1) continue;',
    owner: UNIT('review H2: cycles, self-loops, dangling and repeated edges and duplicate names are refused by every assignment'),
  },
  {
    id: 'M23', what: 'review H2: the four-kinds note dropped from exhibit 02',
    file: 'src/ui/collusionPanel.ts',
    anchor: "    h('div', { class: 'callout callout-info', id: 'tk-kinds' },",
    replace: "    h('div', { class: 'callout callout-info', id: 'tk-kinds-gone', hidden: '' },",
    owner: CLAIM('review H2 and H3: direction, condition (b), the grid and security kept apart'),
  },
  {
    id: 'M24', what: 'review H1: the epochs note dropped from exhibit 05',
    file: 'src/ui/dynamicPanel.ts',
    anchor: "    h('div', { class: 'callout callout-caveat', id: 'dy-epochs' },",
    replace: "    h('div', { class: 'callout callout-caveat', id: 'dy-epochs-gone', hidden: '' },",
    owner: CLAIM('review H1: key epochs and routes after revoking Finance → Audit'),
  },
  {
    id: 'M25', what: 'originals check: Lemma 4.10’s root step with the Bézout coefficients swapped (β^a·α^b)',
    file: 'src/hier/yeh.ts',
    anchor: '  return { a, b, gamma: (modPow(beta, b, n) * modPow(alpha, a, n)) % n };',
    replace: '  return { a, b, gamma: (modPow(beta, a, n) * modPow(alpha, b, n)) % n };',
    owner: UNIT('Yeh 2005 §3: the pair he says cannot collude'),
  },
  {
    id: 'M26', what: 'originals check: Der’s time part drops the wrong period (t + 1 instead of t)',
    file: 'src/hier/yeh.ts',
    anchor: '  const timePart = periods.filter((r) => r !== t).map((r) => g[r]);',
    replace: '  const timePart = periods.filter((r) => r !== t + 1).map((r) => g[r]);',
    owner: UNIT('Yeh 2005 §2 example: a user in C2 for periods 2–4'),
  },
  {
    id: 'M27', what: 'originals check: Yeh’s class key leaves out the class’s own d',
    file: 'src/hier/yeh.ts',
    anchor: '  for (const c of Object.keys(access)) k[c] = modPow(k0, prodMod(access[c].map((x) => d[x]), phi), n);',
    replace: '  for (const c of Object.keys(access)) k[c] = modPow(k0, prodMod(access[c].filter((x) => x !== c).map((x) => d[x]), phi), n);',
    owner: UNIT('Yeh 2005 §2: class keys'),
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
