/**
 * Exhibit 03 — Keys that expire. Yeh's RSA-based time-bound scheme as Ateniese et
 * al. describe it (their Fig. 3), over the page's modulus, and their collusion
 * attack (§4.2) reproduced step by step.
 */
import { bitLength } from '../hier/bigmath';
import { ACCESS, authorityKey, collude, PERIODS, privateInfo, subscriberChecks, YEH_CLASSES, YEH_NAMES, yehOn, type Subscriber, type YehAuthority } from '../hier/yeh';
import { DEFAULT_RANDOM } from '../rng';
import { checkList, type CheckRow } from './checks';
import { h, note, panelIntro, rawData, threatModel, verdict } from './dom';
import { bigCode, hx } from './fmt';
import { getModulus, onModulusChange } from './store';

const weeks = (l: readonly number[]): string => `weeks ${l[0]}–${l[l.length - 1]}`;

export function renderExpirePanel(root: HTMLElement): void {
  const fresh = h('button', { type: 'button', class: 'btn btn-ghost', id: 'te-new' }, 'New exponents and k0');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'te-run' }, 'Let Alice and Bob collude');
  const params = h('div', { id: 'te-params' });
  const subs = h('div', { id: 'te-subs' });
  const out = h('div', { id: 'te-out', class: 'output', 'aria-live': 'polite' });
  let A: YehAuthority | null = null;
  let alice: Subscriber | null = null;
  let bob: Subscriber | null = null;

  function grid(sub: Subscriber, a: YehAuthority): HTMLElement {
    const checks = subscriberChecks(a, sub);
    return h('div', { class: 'table-wrap', role: 'region', 'aria-label': `What ${sub.name} can derive`, tabindex: '0' },
      h('table', { class: 'kat-table compact', id: `te-${sub.name.toLowerCase()}-grid` },
        h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, `${sub.name}: class ↓ week →`), ...Array.from({ length: PERIODS }, (_, t) => h('th', { scope: 'col' }, `week ${t + 1}`)))),
        h('tbody', {}, ...YEH_CLASSES.map((c) => h('tr', {}, h('th', { scope: 'row' }, YEH_NAMES[c]),
          ...Array.from({ length: PERIODS }, (_, t) => {
            const x = checks.find((k) => k.cls === c && k.t === t + 1)!;
            return h('td', { 'data-derived': String(x.derived) }, x.derived ? '✓ derives' : '— no');
          }))))));
  }

  function showSetup(): void {
    if (!A) return;
    const a = A;
    alice = { name: 'Alice', cls: 'u', lambda: [1, 2], s: privateInfo(a, 'u', [1, 2]) };
    bob = { name: 'Bob', cls: 'v', lambda: [2, 3], s: privateInfo(a, 'v', [2, 3]) };
    params.replaceChildren(
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'The public exponents', tabindex: '0' },
        h('table', { class: 'kat-table compact', id: 'te-public' },
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Public value'), h('th', { scope: 'col' }, 'Number'))),
          h('tbody', {},
            h('tr', {}, h('th', { scope: 'row' }, `n (${bitLength(a.pub.n)} bits)`), h('td', {}, bigCode(a.pub.n))),
            ...YEH_CLASSES.map((c) => h('tr', {}, h('th', { scope: 'row' }, `e for ${YEH_NAMES[c]}`), h('td', { class: 'num' }, String(a.pub.e[c])))),
            ...Array.from({ length: PERIODS }, (_, t) => h('tr', {}, h('th', { scope: 'row' }, `g for week ${t + 1}`), h('td', { class: 'num' }, String(a.pub.g[t + 1]))))))),
    );
    const rows = (sub: Subscriber): CheckRow => {
      const c = subscriberChecks(a, sub);
      const reach = ACCESS[sub.cls].map((x) => YEH_NAMES[x]).join(' and ');
      return { key: `sub-${sub.name}`, ok: c.every((x) => x.ok), enforced: true, text: `${sub.name} (${YEH_NAMES[sub.cls]}, ${weeks(sub.lambda)}) derives ${reach} in ${weeks(sub.lambda)} and nothing else — ${c.filter((x) => x.ok).length} of ${c.length} attempts as the subscription says` };
    };
    subs.replaceChildren(
      h('h3', {}, 'Each subscriber on their own'),
      checkList('te-checks', [rows(alice), rows(bob)], 'The subscriber checks'),
      grid(alice, a),
      grid(bob, a),
    );
    out.replaceChildren();
  }

  function attack(): void {
    if (!A || !alice || !bob) return;
    const a = A;
    const r = collude(a.pub, alice, bob);
    const truth = authorityKey(a, 'u', 3);
    const allGreen = [alice, bob].every((s) => subscriberChecks(a, s).every((x) => x.ok));
    const nobody = [alice, bob].every((s) => !subscriberChecks(a, s).find((x) => x.cls === 'u' && x.t === 3)!.entitled);
    const got = r.key === truth;
    const v = got && nobody
      ? verdict('alarm', `${allGreen ? 'BOTH SUBSCRIBERS’ CHECKS PASSED — AND ' : ''}TOGETHER THEY DERIVED SPORTS, WEEK 3, WHICH NEITHER BOUGHT.`)
      : verdict('pass', 'THE COALITION DID NOT GET SPORTS, WEEK 3.');
    v.setAttribute('data-verdict', got && nobody ? 'collusion-derived' : 'collusion-failed');
    out.replaceChildren(
      h('div', { class: 'eq-line' }, h('span', { class: 'trace-tag' }, 'ALICE: HER OWN SPORTS KEY FOR WEEK 2'),
        h('p', {}, 'β = k(Sports, week 2), by Yeh’s own derivation: s_Alice^(g_1) = '), h('p', { class: 'eq-derivation' }, bigCode(r.beta, 'te-beta'))),
      h('div', { class: 'eq-line' }, h('span', { class: 'trace-tag' }, 'BOB: HIS SECRET, RAISED TO e_Business'),
        h('p', {}, 'α = s_Bob^(e_Business) = '), h('p', { class: 'eq-derivation' }, bigCode(r.alpha, 'te-alpha'))),
      h('div', { class: 'eq-line' }, h('span', { class: 'trace-tag' }, 'THE RELATION LEMMA 4.10 NEEDS'),
        h('p', { 'data-field': 'relation' }, `β^(e_Sports) = α^(g_3) mod n: ${r.relationHolds ? 'true, computed both sides' : 'FALSE'}`)),
      h('div', { class: 'eq-line' }, h('span', { class: 'trace-tag' }, 'EXTENDED EUCLID ON THE PUBLIC EXPONENTS'),
        h('p', { class: 'eq-derivation', 'data-field': 'te-bezout' }, `(${r.a})·${a.pub.e.u} + (${r.b})·${a.pub.g[3]} = 1`),
        h('p', {}, 'γ = β^b · α^a = '), h('p', { class: 'eq-derivation' }, bigCode(r.gamma, 'te-gamma')),
        h('p', { 'data-field': 'root' }, `γ^(e_Sports) = α: ${r.rootHolds ? 'true' : 'FALSE'} — γ is an e_Sports-th root the pair was never given.`)),
      h('div', { class: 'eq-line' }, h('span', { class: 'trace-tag' }, 'THE KEY'),
        h('p', {}, 'γ^(g_2) = '), h('p', { class: 'eq-derivation' }, bigCode(r.key, 'te-key')),
        h('p', {}, 'The authority’s key for Sports in week 3: ', bigCode(truth, 'te-authority'), got ? ' — the same number.' : ' — different.')),
      v,
      rawData('te-raw', 'This attack as data', {
        p: hx(a.p), q: hx(a.q), n: hx(a.pub.n), k0: hx(a.k0),
        e: { u: String(a.pub.e.u), v: String(a.pub.e.v), w: String(a.pub.e.w) },
        g: a.pub.g.slice(1).map(String),
        alice: { cls: 'u', lambda: alice.lambda, s: hx(alice.s) },
        bob: { cls: 'v', lambda: bob.lambda, s: hx(bob.s) },
        beta: hx(r.beta), alpha: hx(r.alpha), a: String(r.a), b: String(r.b), gamma: hx(r.gamma), key: hx(r.key), authorityKey: hx(truth),
      }),
    );
  }

  async function regenerate(): Promise<void> {
    const m = await getModulus();
    A = yehOn(m.p, m.q, DEFAULT_RANDOM);
    showSetup();
  }

  fresh.addEventListener('click', () => void regenerate());
  run.addEventListener('click', attack);
  onModulusChange(() => {
    if (A) void regenerate();
  });

  root.replaceChildren(
    panelIntro(
      'Keys that expire',
      'A news site sells packages by the week: Sports and Business, each with the Front page. A subscriber should read their package, and the Front page, only in the weeks they paid for. Time-bound key assignment adds that second dimension: a key for each class and each week.',
      'Yeh published an RSA-based scheme for exactly this in 2005 and claimed it resisted collusion. Ateniese, De Santis, Ferrara and Masucci (ACM CCS 2006) showed two subscribers can combine what they hold into a key neither paid for. Alice buys Sports for weeks 1–2; Bob buys Business for weeks 2–3. Neither bought Sports in week 3.',
    ),
    h('div', { class: 'action-row' }, fresh),
    params,
    subs,
    h('div', { class: 'action-row spaced' }, run),
    out,
    note('info', 'The scheme is Yeh’s (CIKM 2005, §2), built as Ateniese et al. restate it in their Fig. 3 and checked against Yeh’s own text: each class c has a public e_c with secret inverse d_c, each week t a public g_t with secret inverse h_t (inverses modulo φ(n), which only the authority knows). A subscriber to c for weeks λ holds one number, s = k_c^(Π h_t over λ). Their attack needs gcd(e_Sports, g_3) = 1; every exponent here is a distinct 32-bit prime, so it holds. Their general case, a shared factor, is not built. Yeh’s 2008 journal version gives each subscriber a set of weeks instead of an interval, with the same formulas; the same attack applies.'),
    threatModel({
      attacker: 'Two paying subscribers who share what the service gave them.',
      access: 'Alice’s s for Sports, weeks 1–2; Bob’s s for Business, weeks 2–3; the public n, e and g.',
      trusted: 'The service (the authority), which alone knows φ(n), the d and the h.',
      success: 'The Sports key for week 3, equal to the authority’s — a class and week neither subscriber was given.',
      notShown: 'The attacks on the other time-bound schemes of that period (Tzeng’s and Chien’s, which Ateniese et al. list as broken by collusion), and Ateniese et al.’s own provably secure constructions.',
    }),
  );
  void regenerate();
}
