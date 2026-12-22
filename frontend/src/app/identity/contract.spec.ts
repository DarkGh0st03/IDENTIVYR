/*
 * Contract tests against documents captured from the HR-AD laboratory (src/testing/lab-documents.ts).
 * Compiling that file already checks every captured field against the models; these tests check that
 * the synthetic fixtures every other test relies on have the same shape as the real documents, and that
 * the pages present the real documents without deriving, promoting or resolving anything.
 */
import { ADMIN_SESSION_URL } from '../session.page';
import { identityDetail, inventory, principalDetail, summary } from '../../testing/identity-fixtures';
import {
  IDENTITY_DETAIL,
  INVENTORY,
  PRINCIPAL_DETAIL,
  SESSION,
  SOURCE_DETAIL,
  SOURCES,
  SUMMARY,
  violations,
} from '../../testing/contract-schema';
import {
  LAB_IDENTITY_DETAIL,
  LAB_INVENTORY,
  LAB_PRINCIPAL_DETAIL,
  LAB_SESSION,
  LAB_SOURCE_DETAIL,
  LAB_SOURCES,
  LAB_SUMMARY,
} from '../../testing/lab-documents';
import { all, open, q, rows, settle } from '../../testing/page-harness';
import {
  IDENTITY_DETAIL_URL,
  IDENTITY_INVENTORY_URL,
  IDENTITY_SUMMARY_URL,
  PRINCIPAL_DETAIL_URL,
  PROJECTION_SOURCES_URL,
} from './identity-api';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/** The key set of every object in a document, by path; array elements share the path "[]". */
function objectKeys(value: unknown, path = '$', into = new Map<string, Set<string>>()): Map<string, Set<string>> {
  if (Array.isArray(value)) {
    value.forEach((item) => objectKeys(item, `${path}[]`, into));
  } else if (value !== null && typeof value === 'object') {
    const keys = into.get(path) ?? new Set<string>();
    for (const [key, item] of Object.entries(value)) {
      keys.add(key);
      objectKeys(item, `${path}.${key}`, into);
    }
    into.set(path, keys);
  }
  return into;
}

/** Paths where both documents have objects but with different keys (maps keyed by data, such as counts, excluded). */
function shapeDifferences(synthetic: unknown, real: unknown, dataKeyed: readonly string[]): string[] {
  const a = objectKeys(synthetic);
  const b = objectKeys(real);
  const differences: string[] = [];
  for (const [path, keys] of a) {
    const other = b.get(path);
    if (!other || dataKeyed.some((prefix) => path.startsWith(prefix))) {
      continue;
    }
    const missing = [...other].filter((k) => !keys.has(k));
    const extra = [...keys].filter((k) => !other.has(k));
    if (missing.length > 0 || extra.length > 0) {
      differences.push(`${path}: fixture lacks [${missing.join(', ')}], has extra [${extra.join(', ')}]`);
    }
  }
  return differences;
}

/** Objects keyed by data (counts, epochs, source-reported facts): their keys are values, not fields. */
const COUNT_MAPS = [
  '$.summary.',
  '$.identities[].employment',
  '$.identity.employment',
  '$.context.epochs',
];

describe('Contract with the core: synthetic fixtures against captured documents', () => {
  it('builds the inventory fixture with the shape of the real inventory', () => {
    expect(shapeDifferences(inventory(), LAB_INVENTORY, COUNT_MAPS)).toEqual([]);
  });

  it('builds the summary and principal detail fixtures with the real shapes', () => {
    expect(shapeDifferences(summary(), LAB_SUMMARY, COUNT_MAPS)).toEqual([]);
    expect(shapeDifferences(principalDetail(), LAB_PRINCIPAL_DETAIL, COUNT_MAPS)).toEqual([]);
  });

  it('really compares something: the comparison sees a renamed field', () => {
    const renamed: Json = JSON.parse(JSON.stringify(LAB_INVENTORY).replace('"definitiveCurrent"', '"definitive"'));
    expect(shapeDifferences(renamed, LAB_INVENTORY, COUNT_MAPS).length).toBeGreaterThan(0);
  });
});

describe('Contract with the core: runtime schema (what the console relies on)', () => {
  const copy = <T>(value: T): T => structuredClone(value);
  type Mutable = Record<string, unknown>;
  const at = (value: unknown, ...keys: Array<string | number>): Mutable =>
    keys.reduce<unknown>((v, k) => (v as Mutable)[k], value) as Mutable;
  const principalIndex = (outcome: string) =>
    LAB_INVENTORY.principals.findIndex((p) => p.association.outcome === outcome);

  it('accepts every captured document', () => {
    expect(violations(LAB_SUMMARY, SUMMARY)).toEqual([]);
    expect(violations(LAB_INVENTORY, INVENTORY)).toEqual([]);
    expect(violations(LAB_IDENTITY_DETAIL, IDENTITY_DETAIL)).toEqual([]);
    expect(violations(LAB_PRINCIPAL_DETAIL, PRINCIPAL_DETAIL)).toEqual([]);
    expect(violations(LAB_SOURCES, SOURCES)).toEqual([]);
    expect(violations(LAB_SOURCE_DETAIL, SOURCE_DETAIL)).toEqual([]);
    expect(violations(LAB_SESSION, SESSION)).toEqual([]);
  });

  it('accepts every synthetic fixture the other tests rely on', () => {
    expect(violations(summary(), SUMMARY)).toEqual([]);
    expect(violations(inventory(), INVENTORY)).toEqual([]);
    expect(violations(identityDetail(), IDENTITY_DETAIL)).toEqual([]);
    expect(violations(principalDetail(), PRINCIPAL_DETAIL)).toEqual([]);
  });

  it('accepts what the contract allows: an absent optional field, null, a new key of a data-keyed map', () => {
    const doc = copy(LAB_INVENTORY);
    at(doc, 'principals', 0, 'evidence')['latestRun'] = null;
    at(doc, 'summary', 'nativeKinds')['AD_SOMETHING_NEW'] = 3;
    at(doc, 'context', 'epochs')['another-source'] = '7';
    expect(violations(doc, INVENTORY)).toEqual([]);
  });

  // Negative controls: each kind of drift, applied to a copy of a captured document, must be reported.
  const drifts: Array<[string, (doc: Mutable) => void, string]> = [
    ['a nested object removed', (d) => delete at(d, 'principals', 0)['classification'], '$.principals[0].classification: missing'],
    ['a required field removed', (d) => delete at(d, 'context')['evaluatedAt'], '$.context.evaluatedAt: missing'],
    ['a field removed from one array element only', (d) => delete at(d, 'principals', 5, 'association')['currency'], '$.principals[5].association.currency: missing'],
    ['a type changed', (d) => (at(d, 'summary')['identities'] = '100'), '$.summary.identities: expected integer, got "100"'],
    ['an unknown enum value', (d) => (at(d, 'principals', 0, 'association')['outcome'] = 'PROBABLE'), 'is not one of'],
    ['a cardinality change (ambiguous without candidates)', (d) => (at(d, 'principals', principalIndex('AMBIGUOUS'), 'association')['candidates'] = []), 'AMBIGUOUS without candidates'],
    ['a cardinality change (an array became one object)', (d) => (at(d)['claimantGroups'] = at(d, 'claimantGroups', 0)), '$.claimantGroups: expected array, got object'],
    ['a confirmed association without its identity', (d) => (at(d, 'principals', principalIndex('CONFIRMED'), 'association')['identityId'] = null), 'identityId is null for CONFIRMED'],
    ['reference detail on a principal', (d) => (at(d, 'principals', 0)['reference'] = { kind: 'User', name: 'x', namespace: null, apiGroup: null, bindings: [], serviceAccounts: [] }), 'reference detail on a PRINCIPAL'],
    ['an unexpected field', (d) => (at(d, 'principals', 0, 'ownership')['owner'] = 'someone'), '$.principals[0].ownership.owner: unexpected field'],
    ['a null where null is not allowed', (d) => (at(d, 'principals', 0)['ref'] = null), '$.principals[0].ref: expected object, got null'],
  ];
  for (const [name, drift, expected] of drifts) {
    it(`reports ${name}`, () => {
      const doc = copy(LAB_INVENTORY) as unknown as Mutable;
      drift(doc);
      const found = violations(doc, INVENTORY);
      expect(found.some((v) => v.includes(expected)), found.join('\n')).toBe(true);
    });
  }
});

describe('Contract with the core: pages on captured documents', () => {
  it('reports the counts the evaluation reports, not the length of what it received', async () => {
    const { harness, http } = await open('/overview');
    http.expectOne(IDENTITY_SUMMARY_URL).flush(LAB_SUMMARY);
    const el = await settle(harness);
    expect(q(el, 'count-identities')?.textContent?.trim()).toBe('100');
    expect(q(el, 'count-principals')?.textContent?.trim()).toBe('178');
    expect(q(el, 'count-definitive')?.textContent?.trim()).toBe('92');
    expect(q(el, 'count-references')?.textContent?.trim()).toBe('0');
    expect(q(el, 'ownership')?.textContent).toContain('Undetermined for 178');
  });

  it('lists the captured principals with undetermined ownership and unresolved ambiguity', async () => {
    const { harness, http } = await open('/principals?outcome=AMBIGUOUS');
    http.expectOne(IDENTITY_INVENTORY_URL).flush(LAB_INVENTORY);
    const el = await settle(harness);
    const listed = rows(el, 'principals');
    expect(listed.length).toBe(LAB_INVENTORY.principals.filter((p) => p.association.outcome === 'AMBIGUOUS').length);
    expect(listed.length).toBeGreaterThan(0);
    expect(listed.every((r) => r.textContent?.includes('Undetermined'))).toBe(true);
    // An ambiguous principal names no identity: candidates are counted, never chosen.
    expect(listed.some((r) => r.textContent?.includes('idv-identity:'))).toBe(false);
  });

  it('shows a captured identity whose associations are ambiguous as not definitive', async () => {
    const id = LAB_IDENTITY_DETAIL.identity.identityId;
    const { harness, http } = await open(`/identities/detail?id=${id}`);
    http.expectOne((r) => r.url === IDENTITY_DETAIL_URL).flush(LAB_IDENTITY_DETAIL);
    const el = await settle(harness);
    const associations = rows(el, 'associations');
    expect(associations).toHaveLength(LAB_IDENTITY_DETAIL.identity.associations.length);
    expect(associations.every((r) => r.textContent?.includes('Ambiguous (not resolved)'))).toBe(true);
    expect(all(el, '[data-testid="claimant-group"]')).toHaveLength(LAB_IDENTITY_DETAIL.claimantGroups.length);
  });

  it('shows a captured service-indicated account as an indication, without ownership', async () => {
    const r = LAB_PRINCIPAL_DETAIL.principal.ref;
    const { harness, http } = await open(
      `/principals/detail?source=${r.source}&type=${r.type}&nativeId=${encodeURIComponent(r.nativeId)}`,
    );
    http.expectOne((req) => req.url === PRINCIPAL_DETAIL_URL).flush(LAB_PRINCIPAL_DETAIL);
    const el = await settle(harness);
    expect(q(el, 'operator')?.textContent).toContain('Service indicated by an attribute');
    expect(q(el, 'definitive')?.textContent).toBe('No');
    expect(q(el, 'ownership')?.textContent).toContain('Undetermined');
  });

  it('does not present the anchor evidence of an ambiguous principal as an association', async () => {
    // The core attaches the only candidate's anchor evidence to a single-candidate AMBIGUOUS association.
    const principal = LAB_INVENTORY.principals.find(
      (p) => p.association.outcome === 'AMBIGUOUS' && p.association.anchorEvidence !== null,
    );
    expect(principal).toBeDefined();
    const r = principal!.ref;
    const { harness, http } = await open(
      `/principals/detail?source=${r.source}&type=${r.type}&nativeId=${encodeURIComponent(r.nativeId)}`,
    );
    http
      .expectOne((req) => req.url === PRINCIPAL_DETAIL_URL)
      .flush({ context: LAB_INVENTORY.context, principal, claimantGroups: [] });
    const el = await settle(harness);
    const heading = q(el, 'anchor-evidence-heading')?.textContent ?? '';
    expect(heading).toContain('only candidate (not an association)');
    expect(heading).not.toContain('associated identity');
    expect(q(el, 'definitive')?.textContent).toBe('No');
  });

  it('shows the captured sources', async () => {
    const { harness, http } = await open('/sources');
    http.expectOne(PROJECTION_SOURCES_URL).flush(LAB_SOURCES);
    const el = await settle(harness);
    expect(rows(el, 'sources')).toHaveLength(LAB_SOURCES.sources.length);
  });

  it('shows the coverage of a captured source, absence eligibility included', async () => {
    const source = LAB_SOURCE_DETAIL.source.source;
    const { harness, http } = await open(`/sources/${source}`);
    http.expectOne(`${PROJECTION_SOURCES_URL}/${source}`).flush(LAB_SOURCE_DETAIL);
    const el = await settle(harness);
    expect(rows(el, 'coverage')).toHaveLength(LAB_SOURCE_DETAIL.coverage.length);
    expect(all(el, '[data-testid="absence-eligible"]').every((c) => c.textContent?.startsWith('Received at '))).toBe(true);
  });

  it('shows a coverage entry without an eligible run as unable to conclude absence', async () => {
    const [first, ...rest] = LAB_SOURCE_DETAIL.coverage;
    const doc = { ...LAB_SOURCE_DETAIL, coverage: [{ ...first, latestEligibleForAbsence: null }, ...rest] };
    const { harness, http } = await open(`/sources/${doc.source.source}`);
    http.expectOne(`${PROJECTION_SOURCES_URL}/${doc.source.source}`).flush(doc);
    const el = await settle(harness);
    expect(q(el, 'absence-eligible')?.textContent).toBe('None: absence cannot be concluded');
  });

  it('shows the captured administrator session', async () => {
    const { harness, http } = await open('/session');
    http.expectOne(ADMIN_SESSION_URL).flush(LAB_SESSION);
    const el = await settle(harness);
    expect(q(el, 'session-username')?.textContent).toBe(LAB_SESSION.username);
    expect(q(el, 'session-acr')?.textContent).toBe(LAB_SESSION.authenticationLevel);
  });
});
