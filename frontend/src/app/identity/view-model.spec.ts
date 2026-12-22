import { identities, inventory, principals } from '../../testing/identity-fixtures';
import { CorrelationOutcome } from './identity.models';
import {
  CURRENCY_TEXT,
  EMPTY_PRINCIPAL_FILTER,
  OUTCOME_TEXT,
  PAGE_SIZE,
  codeText,
  eventValue,
  filterIdentities,
  filterPrincipals,
  label,
  pageOf,
  pageParam,
  sortPrincipals,
} from './view-model';

describe('presentation vocabulary', () => {
  it('never presents a weaker outcome as a confirmation or a negative', () => {
    const notConfirmed: CorrelationOutcome[] = ['CANDIDATE', 'AMBIGUOUS', 'UNRESOLVED', 'UNSUPPORTED', 'NOT_APPLICABLE'];
    for (const o of notConfirmed) {
      expect(OUTCOME_TEXT[o].label.toLowerCase()).not.toContain('confirmed ');
      expect(OUTCOME_TEXT[o].label).not.toMatch(/^Confirmed/);
      expect(OUTCOME_TEXT[o].label.toLowerCase()).not.toMatch(/\b(none|absent|missing|orphan|no owner)\b/);
    }
    expect(OUTCOME_TEXT.UNSUPPORTED.explanation).toContain('not a negative');
    expect(OUTCOME_TEXT.CANDIDATE.label).toContain('not confirmed');
  });

  it('presents an unknown currency as unknown, not as absent', () => {
    expect(CURRENCY_TEXT.UNKNOWN.label).toBe('Current state unknown');
  });

  it('shows unknown API values verbatim and missing values as not reported', () => {
    expect(label(OUTCOME_TEXT as Record<string, { label: string }>, 'FUTURE_OUTCOME')).toBe('FUTURE_OUTCOME');
    expect(label(OUTCOME_TEXT, null)).toBe('Not reported');
    expect(codeText('no-rule-enabled')).toBe('no rule enabled');
  });
});

describe('client-side search and filters', () => {
  it('filters identities by identifier, outcome and finding', () => {
    const all = identities();
    expect(filterIdentities(all, { q: 'e-2', outcome: '', finding: '' }).map((i) => i.anchor.nativeId)).toEqual(['E-2']);
    expect(filterIdentities(all, { q: '', outcome: 'CONFIRMED', finding: '' })).toHaveLength(1);
    expect(filterIdentities(all, { q: '', outcome: 'NONE', finding: '' }).map((i) => i.anchor.nativeId)).toEqual(['E-2']);
    expect(filterIdentities(all, { q: '', outcome: '', finding: 'anchor-historical' })).toHaveLength(1);
    expect(filterIdentities(all, { q: 'S-1-5-21-1-1001', outcome: '', finding: '' })).toHaveLength(1);
  });

  it('filters principals by each criterion and combines them', () => {
    const all = principals();
    expect(filterPrincipals(all, EMPTY_PRINCIPAL_FILTER)).toHaveLength(4);
    expect(filterPrincipals(all, { ...EMPTY_PRINCIPAL_FILTER, source: 'pg-lab' })).toHaveLength(1);
    expect(filterPrincipals(all, { ...EMPTY_PRINCIPAL_FILTER, outcome: 'AMBIGUOUS' })).toHaveLength(1);
    expect(filterPrincipals(all, { ...EMPTY_PRINCIPAL_FILTER, kind: 'AD_USER', outcome: 'CONFIRMED' })).toHaveLength(1);
    expect(filterPrincipals(all, { ...EMPTY_PRINCIPAL_FILTER, currency: 'UNKNOWN' })).toHaveLength(1);
    expect(filterPrincipals(all, { ...EMPTY_PRINCIPAL_FILTER, q: '  APP_READER ' })).toHaveLength(1);
    expect(filterPrincipals(all, { ...EMPTY_PRINCIPAL_FILTER, operator: 'HUMAN_ASSOCIATED' })).toHaveLength(1);
  });

  it('searches reference names and namespaces', () => {
    expect(filterPrincipals(inventory().references, { ...EMPTY_PRINCIPAL_FILTER, q: 'alice' })).toHaveLength(1);
  });

  it('sorts stably and keeps the API order by default', () => {
    const all = principals();
    expect(sortPrincipals(all, 'api')).toEqual(all);
    expect(sortPrincipals(all, 'source').map((p) => p.ref.source)).toEqual(['ad-lab', 'ad-lab', 'ad-lab', 'pg-lab']);
    expect(sortPrincipals(all, 'source').slice(0, 3)).toEqual(all.slice(0, 3));
    expect(sortPrincipals(all, 'outcome')[0].association.outcome).toBe('AMBIGUOUS');
  });
});

describe('presentation paging', () => {
  const items = Array.from({ length: PAGE_SIZE * 2 + 5 }, (_, i) => i);

  it('slices pages and clamps the page number', () => {
    expect(pageOf(items, 1).items).toHaveLength(PAGE_SIZE);
    expect(pageOf(items, 3)).toMatchObject({ page: 3, pages: 3, total: PAGE_SIZE * 2 + 5 });
    expect(pageOf(items, 3).items).toHaveLength(5);
    expect(pageOf(items, 99).page).toBe(3);
    expect(pageOf([], 1)).toMatchObject({ page: 1, pages: 1, total: 0 });
  });

  it('reads only positive integers from the URL', () => {
    expect(pageParam('2')).toBe(2);
    for (const bad of ['0', '-1', '1.5', 'x', '', null, undefined]) {
      expect(pageParam(bad)).toBe(1);
    }
  });
});

describe('eventValue', () => {
  it('reads inputs and selects only', () => {
    const input = document.createElement('input');
    input.value = 'abc';
    const event = new Event('input');
    input.dispatchEvent(event);
    expect(eventValue(event)).toBe('abc');
    expect(eventValue(new Event('x'))).toBe('');
  });
});
