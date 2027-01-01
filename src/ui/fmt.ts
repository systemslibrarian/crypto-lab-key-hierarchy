import { abbrev } from '../hier/bigmath';
import { SIX } from '../hier/poset';
import { h } from './dom';

export const nameOf = (i: number): string => SIX.names[i];
export const list = (xs: readonly string[]): string => (xs.length <= 1 ? xs.join('') : `${xs.slice(0, -1).join(', ')} and ${xs[xs.length - 1]}`);
/** A long number as abbreviated hex inside <code>, with the full value in a title-free data attribute. */
export const bigCode = (x: bigint, field?: string): HTMLElement => h('code', { class: 'big', 'data-field': field }, abbrev(x));
export const hx = (x: bigint): string => x.toString(16);
export const pct = (x: number, digits = 1): string => `${(x * 100).toFixed(digits)}%`;
