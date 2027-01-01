/**
 * Exhibit 05 — Adding a class, revoking an edge. Both schemes, computed.
 */
import { setupAbff, toHex } from '../hier/abff';
import { randomUnit } from '../hier/bigmath';
import { abffAddClass, abffRevokeEdge, aklAddClass, aklRevokeEdge } from '../hier/dynamic';
import { AUDIT, FIG2_PRIMES, FINANCE, RESEARCH, SIX } from '../hier/poset';
import { DEFAULT_RANDOM } from '../rng';
import { hasse, type Mark } from './graph';
import { control, evidenceRetired, h, panelIntro, rawData, select, selectWrap, threatModel, toneChip } from './dom';
import { list } from './fmt';
import { getModulus } from './store';

type Op = 'add' | 'revoke';

export function renderDynamicPanel(root: HTMLElement): void {
  const op = select('dy-op', [['add', 'Add a class: Archive, below Research'], ['revoke', 'Revoke an edge: Finance may no longer read Audit']], 'revoke');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'dy-run' }, 'Make the change in both schemes');
  const diagram = h('div', { class: 'hasse-wrap', id: 'dy-diagram' });
  const out = h('div', { id: 'dy-out', class: 'output', 'aria-live': 'polite' });
  let shown = '';

  async function compute(): Promise<void> {
    run.setAttribute('disabled', '');
    const which = op.value as Op;
    const m = await getModulus();
    const k0 = randomUnit(m.n, DEFAULT_RANDOM);
    const abff = await setupAbff(SIX, DEFAULT_RANDOM);
    const rows: HTMLElement[] = [];
    let data: Record<string, unknown>;
    if (which === 'add') {
      const a = aklAddClass(SIX, FIG2_PRIMES, 'Archive', RESEARCH, 17n);
      const b = await abffAddClass(abff, 'Archive', RESEARCH, DEFAULT_RANDOM);
      const names = a.P.names;
      diagram.replaceChildren(hasse(a.P, (i) => `t = ${a.after[i]}`, new Map<number, Mark>([...a.changed.map((i) => [i, 'changed'] as [number, Mark]), [6, 'new']]), 'After adding Archive (Akl–Taylor primes, Archive’s prime 17)'));
      rows.push(
        h('tr', {}, h('th', { scope: 'row' }, 'Existing keys that change'),
          h('td', { 'data-field': 'akl-changed' }, toneChip(a.changed.length ? 'alarm' : 'optimal', `${a.changed.length}: ${list(a.changed.map((i) => names[i]))}`, 'akl-changed')),
          h('td', { 'data-field': 'abff-changed' }, toneChip(b.keysChanged.length ? 'alarm' : 'optimal', `${b.keysChanged.length}${b.keysChanged.length ? `: ${list(b.keysChanged.map((i) => names[i]))}` : ''}`, 'abff-changed'))),
        h('tr', {}, h('th', { scope: 'row' }, 'Keys or secrets the authority hands out again'),
          h('td', { 'data-field': 'akl-reissued' }, `${a.reissued} (the ${a.changed.length} changed keys and Archive’s new one)`),
          h('td', { 'data-field': 'abff-reissued' }, `${b.secretsRedistributed + 1} (Archive’s new secret only)`)),
        h('tr', {}, h('th', { scope: 'row' }, 'Public values that change'),
          h('td', { 'data-field': 'akl-public' }, `${a.changed.length + 1}: the t of ${list(a.changed.map((i) => names[i]))}, and Archive’s new t`),
          h('td', { 'data-field': 'abff-public' }, `${b.publicChanged} (Archive’s label and the edge Research → Archive)`)),
      );
      data = { op: which, akl: { before: a.before.map(String), after: a.after.map(String), changed: a.changed, reissued: a.reissued }, abff: { keysChanged: b.keysChanged, secretsRedistributed: b.secretsRedistributed, publicChanged: b.publicChanged, S: b.scheme.S.map(toHex), labels: b.scheme.pub.labels.map(toHex), edges: Object.fromEntries([...b.scheme.pub.edges].map(([n, y]) => [n, toHex(y)])) } };
    } else {
      const a = aklRevokeEdge(SIX, FIG2_PRIMES, FINANCE, AUDIT, m.n, k0, DEFAULT_RANDOM);
      const b = await abffRevokeEdge(abff, FINANCE, AUDIT, DEFAULT_RANDOM);
      diagram.replaceChildren(hasse(a.P, (i) => `t = ${a.after[i]}`, new Map<number, Mark>(a.changed.map((i) => [i, 'changed'])), 'After removing the edge Finance → Audit (Akl–Taylor primes)'));
      rows.push(
        h('tr', {}, h('th', { scope: 'row' }, 'Existing keys that change'),
          h('td', { 'data-field': 'akl-changed' }, `${a.changed.length}: ${list(a.changed.map((i) => SIX.names[i]))} (t ${a.before[FINANCE]} → ${a.after[FINANCE]})`),
          h('td', { 'data-field': 'abff-changed' }, `${b.keysChanged.length}: ${list(b.keysChanged.map((i) => SIX.names[i]))} (relabelled, same secret)`)),
        h('tr', {}, h('th', { scope: 'row' }, 'Can Finance still derive Audit’s key with what it already holds?'),
          h('td', { 'data-field': 'akl-ex-member' }, toneChip(a.sameK0StillDerives ? 'alarm' : 'optimal', a.sameK0StillDerives ? `YES with the same k0 — its old key to the power ${a.exponent} is still Audit’s key` : 'no', 'akl-ex-member'),
            ' ', toneChip(a.newK0StillDerives ? 'alarm' : 'optimal', a.newK0StillDerives ? 'still yes after a new k0' : 'no after a new k0', 'akl-new-k0')),
          h('td', { 'data-field': 'abff-ex-member' }, toneChip(b.exMemberStillDerives ? 'alarm' : 'optimal', b.exMemberStillDerives ? 'YES' : 'no — every t it ever held was tried on every edge', 'abff-ex-member'))),
        h('tr', {}, h('th', { scope: 'row' }, 'Keys or secrets the authority hands out again'),
          h('td', { 'data-field': 'akl-reissued' }, `${a.reissuedWithNewK0}: to lock Finance out, k0 itself must change, so every class gets a new key`),
          h('td', { 'data-field': 'abff-reissued' }, `${b.secretsRedistributed}: Audit’s users recompute k from their secret and the new public label`)),
        h('tr', {}, h('th', { scope: 'row' }, 'Public values that change'),
          h('td', { 'data-field': 'akl-public' }, `${a.changed.length}: the t of ${list(a.changed.map((i) => SIX.names[i]))} (a new k0 changes keys, which are not public)`),
          h('td', { 'data-field': 'abff-public' }, `${b.publicChanged}: Audit’s label, the edge Research → Audit, the removed edge Finance → Audit`)),
        h('tr', {}, h('th', { scope: 'row' }, 'Does Research still reach Audit?'), h('td', { 'data-field': 'akl-others' }, a.after[AUDIT] % a.after[RESEARCH] === 0n ? `yes (t_Research = ${a.after[RESEARCH]} still divides t_Audit = ${a.after[AUDIT]})` : 'NO'), h('td', { 'data-field': 'abff-others' }, b.othersStillDerive ? 'yes, with the new key' : 'NO')),
      );
      data = { op: which, akl: { before: a.before.map(String), after: a.after.map(String), changed: a.changed, exponent: a.exponent === null ? null : String(a.exponent), sameK0StillDerives: a.sameK0StillDerives, newK0StillDerives: a.newK0StillDerives }, abff: { keysChanged: b.keysChanged, relabelled: b.relabelled, secretsRedistributed: b.secretsRedistributed, publicChanged: b.publicChanged, exMemberStillDerives: b.exMemberStillDerives, othersStillDerive: b.othersStillDerive } };
    }
    out.replaceChildren(
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'The change in both schemes', tabindex: '0' },
        h('table', { class: 'kat-table compare-table', id: 'dy-table' },
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, ''), h('th', { scope: 'col' }, 'Akl–Taylor primes'), h('th', { scope: 'col' }, 'Edge tokens (Atallah et al.)'))),
          h('tbody', {}, ...rows))),
      rawData('dy-raw', 'This change as data', data),
    );
    shown = which;
    run.removeAttribute('disabled');
  }

  op.addEventListener('change', () => {
    if (op.value === shown || !shown) return;
    out.replaceChildren(evidenceRetired('You picked another change. The table shown was for the old one; press “Make the change in both schemes”.'));
    shown = '';
  });
  run.addEventListener('click', () => void compute());

  root.replaceChildren(
    panelIntro(
      'Adding a class, revoking an edge',
      'Organisations change. A new class appears; a department loses access to another’s data. A key hierarchy has to follow without re-keying everybody — and when access is taken away, the class that lost it must not keep deriving with the keys it already holds.',
      'Pick a change. Both schemes make it, for real, and the table counts what it cost.',
    ),
    h('div', { class: 'controls' }, control('dy-op', 'The change', selectWrap(op)), h('div', { class: 'action-row' }, run)),
    diagram,
    out,
    threatModel({
      attacker: 'For a revocation: the class that lost access, keeping everything it could derive before.',
      access: 'Its old key (Akl–Taylor) or its old t and every t it derived (edge tokens), and the new public values.',
      trusted: 'The authority, which makes the change.',
      success: 'Deriving the new key of the class it lost.',
      notShown: 'Data already encrypted under the old keys: anyone who held an old key can still read old data unless it is re-encrypted — in either scheme.',
    }),
  );
  void compute();
}
