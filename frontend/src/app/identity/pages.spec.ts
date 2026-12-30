import { TestBed } from '@angular/core/testing';
import { all, open, q, rows, settle } from '../../testing/page-harness';
import {
  ALICE_AD,
  ID_ALICE,
  K8S_REF,
  identityDetail,
  inventory,
  principalDetail,
  references,
  summary,
} from '../../testing/identity-fixtures';
import { IDENTITY_INVENTORY_URL, IDENTITY_SUMMARY_URL, PRINCIPAL_DETAIL_URL } from './identity-api';
import { PrincipalDetailDocument } from './identity.models';
import { InventoryStore } from './inventory.store';
import { LAB_SUMMARY } from '../../testing/lab-documents';


describe('Overview page', () => {
  it('shows the evaluation, counts and sources as the API reports them', async () => {
    const { harness, http } = await open('/overview');
    http.expectOne(IDENTITY_SUMMARY_URL).flush(summary());
    const el = await settle(harness);

    expect(q(el, 'evaluated-at')?.textContent).toContain('2026-12-21T10:00:00Z');
    expect(q(el, 'count-identities')?.textContent?.trim()).toBe('2');
    expect(q(el, 'count-references')?.textContent?.trim()).toBe('1');
    expect(q(el, 'count-definitive')?.textContent?.trim()).toBe('1');
    expect(q(el, 'ownership')?.textContent).toContain('not derived');
    expect(q(el, 'authoritative-source')?.textContent).toContain('hr-lab');
    // A source that was not evaluated is shown as such, with its reason; never as zero findings.
    expect(rows(el, 'evaluated-sources')[1].textContent).toContain('No: source not published');
    expect(q(el, 'limitations')?.textContent).toContain('ownership not derived');
    http.verify();
  });

  it('says so when no authoritative source is configured', async () => {
    const { harness, http } = await open('/overview');
    const doc = summary();
    doc.authoritativeSource = { configured: false, source: null, health: null, identityConfidence: null, incomplete: false };
    doc.context.rules = [];
    http.expectOne(IDENTITY_SUMMARY_URL).flush(doc);
    const el = await settle(harness);
    expect(q(el, 'no-authoritative-source')).not.toBeNull();
    expect(q(el, 'no-rules')?.textContent).toContain('classification-only');
  });

  it('never presents a count as covering a source that was not evaluated', async () => {
    const { harness, http } = await open('/overview');
    const doc = summary();
    doc.authoritativeSource.incomplete = true;
    http.expectOne(IDENTITY_SUMMARY_URL).flush(doc);
    const el = await settle(harness);
    const scope = q(el, 'counts-scope')?.textContent ?? '';
    expect(scope).toContain('Not evaluated: k8s-lab');
    expect(scope).toContain('including 0, says nothing about that source');
    expect(scope).toContain('identities may be missing');
  });

  it('states the scope of the counts without qualification when every source was evaluated', async () => {
    const { harness, http } = await open('/overview');
    http.expectOne(IDENTITY_SUMMARY_URL).flush(LAB_SUMMARY);
    const el = await settle(harness);
    const scope = q(el, 'counts-scope')?.textContent ?? '';
    expect(scope).toContain('describe the sources that were evaluated');
    expect(scope).not.toContain('Not evaluated');
    expect(scope).not.toContain('incomplete');
  });

  it.each([
    [422, 'evaluation-refused', false],
    [429, 'busy', true],
    [503, 'unavailable', true],
    [403, 'forbidden', false],
  ])('shows status %i as %s', async (status, problem, retry) => {
    const { harness, http } = await open('/overview');
    http.expectOne(IDENTITY_SUMMARY_URL).flush(null, { status, statusText: 'x' });
    const el = await settle(harness);
    expect(q(el, 'api-error')?.getAttribute('data-problem')).toBe(problem);
    expect(q(el, 'counts')).toBeNull();
    expect(q(el, 'retry') !== null).toBe(retry);
  });

  it('retries only when asked', async () => {
    const { harness, http } = await open('/overview');
    http.expectOne(IDENTITY_SUMMARY_URL).flush(null, { status: 429, statusText: 'Too Many Requests' });
    const el = await settle(harness);
    http.expectNone(IDENTITY_SUMMARY_URL);
    (q(el, 'retry') as HTMLButtonElement).click();
    TestBed.tick();
    http.expectOne(IDENTITY_SUMMARY_URL).flush(summary());
    expect(q(await settle(harness), 'counts')).not.toBeNull();
  });

  it.each([['30', 'Wait at least 30 seconds before you retry.'], ['1', 'Wait at least 1 second before you retry.'], [null, null], ['Sun, 27 Dec 2026 10:00:00 GMT', null]])(
    'says how long to wait after too many requests, and stays signed in (%s)', async (wait, words) => {
      const { harness, http, auth } = await open('/overview');
      http.expectOne(IDENTITY_SUMMARY_URL).flush({ error: 'request-limit' }, { status: 429, statusText: 'x', headers: wait === null ? {} : { 'Retry-After': wait } });
      const el = await settle(harness);
      expect(q(el, 'api-error')?.getAttribute('data-problem')).toBe('too-many-requests');
      expect(q(el, 'api-error')?.textContent).toContain('Too many requests (429)');
      expect(q(el, 'retry-after')?.textContent ?? null).toBe(words);
      expect(auth.calls.signIn).toEqual([]);
      http.expectNone(IDENTITY_SUMMARY_URL);
      (q(el, 'retry') as HTMLButtonElement).click();
      TestBed.tick();
      http.expectOne(IDENTITY_SUMMARY_URL);
    },
  );

  it('offers to sign in again on 401, returning to the same page', async () => {
    const { harness, http, auth } = await open('/overview');
    http.expectOne(IDENTITY_SUMMARY_URL).flush(null, { status: 401, statusText: 'Unauthorized' });
    const el = await settle(harness);
    (q(el, 'sign-in-again') as HTMLButtonElement).click();
    expect(auth.calls.signIn).toEqual(['/overview']);
  });

  it('reports a network failure', async () => {
    const { harness, http } = await open('/overview');
    http.expectOne(IDENTITY_SUMMARY_URL).error(new ProgressEvent('error'));
    const el = await settle(harness);
    expect(q(el, 'api-error')?.getAttribute('data-problem')).toBe('network');
  });
});

describe('Identities page', () => {
  it('lists identities and filters them from the URL', async () => {
    const { harness, http } = await open('/identities?outcome=NONE');
    http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
    const el = await settle(harness);
    expect(q(el, 'result-count')?.textContent).toContain('1 of 2 identities');
    expect(rows(el, 'identities')[0].textContent).toContain('E-2');
    expect(rows(el, 'identities')[0].textContent).toContain('None in this evaluation');
  });

  it('shows empty filter fields when the URL has no filter parameters', async () => {
    const { harness, http } = await open('/identities');
    http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
    const el = await settle(harness);
    const search = el.querySelector<HTMLInputElement>('[data-testid="search"]');
    expect(search?.value).toBe('');
    expect(el.querySelector<HTMLSelectElement>('[data-testid="filter-outcome"]')?.value).toBe('');
    expect(q(el, 'result-count')?.textContent).toContain('2 of 2 identities');
  });

  it('distinguishes an empty evaluation from no match', async () => {
    const { harness, http } = await open('/identities?q=nothing-matches');
    const doc = inventory();
    http.expectOne(IDENTITY_INVENTORY_URL).flush(doc);
    let el = await settle(harness);
    expect(q(el, 'empty')?.textContent).toContain('No identity matches');

    await harness.navigateByUrl('/identities');
    TestBed.inject(InventoryStore).reload();
    TestBed.tick();
    http.expectOne(IDENTITY_INVENTORY_URL).flush({ ...doc, identities: [] });
    el = await settle(harness);
    expect(q(el, 'empty')?.textContent).toContain('reports no organizational identity');
  });

  it('never shows a refused listing as an empty one', async () => {
    const { harness, http } = await open('/identities');
    http.expectOne(IDENTITY_INVENTORY_URL).flush(null, { status: 422, statusText: 'Unprocessable' });
    const el = await settle(harness);
    expect(q(el, 'api-error')?.getAttribute('data-problem')).toBe('evaluation-refused');
    expect(q(el, 'empty')).toBeNull();
    expect(q(el, 'result-count')).toBeNull();
  });
});

describe('Principals page', () => {
  it.each(['/identities', '/principals'])('names every filter of %s by an explicit label', async (url) => {
    const { harness, http } = await open(url);
    http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
    const el = await settle(harness);
    const controls = all(el, 'form.filters input, form.filters select') as Array<HTMLInputElement | HTMLSelectElement>;
    expect(controls.length).toBeGreaterThan(2);
    for (const control of controls) {
      const label = el.querySelector(`label[for="${control.id}"]`);
      expect(control.id, control.name).not.toBe('');
      expect(label?.contains(control), control.name).toBe(true);
    }
  });

  it('lists principals, not references, by default', async () => {
    const { harness, http } = await open('/principals');
    http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
    const el = await settle(harness);
    expect(rows(el, 'principals')).toHaveLength(4);
    expect(el.textContent).not.toContain('alice');
    // Ownership is never derived.
    expect(rows(el, 'principals').every((r) => r.textContent?.includes('Undetermined'))).toBe(true);
  });

  it('shows outcomes by name and does not promote a candidate', async () => {
    const { harness, http } = await open('/principals?outcome=CANDIDATE');
    http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
    const el = await settle(harness);
    const row = rows(el, 'principals')[0];
    expect(row.querySelector('[data-testid="outcome"]')?.textContent).toBe('Candidate (not confirmed)');
    expect(row.textContent).not.toContain(ID_ALICE);
  });

  it('shows the filters of the URL as selected, including one this evaluation has no value for', async () => {
    const { harness, http } = await open('/principals?outcome=CANDIDATE&kind=ad.nothing-like-this');
    http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
    const el = await settle(harness);
    const select = (id: string) => el.querySelector<HTMLSelectElement>(`[data-testid="${id}"]`);
    expect(select('filter-outcome')?.value).toBe('CANDIDATE');
    expect(select('filter-kind')?.value).toBe('ad.nothing-like-this');
    expect(select('filter-source')?.value).toBe('');
    expect(rows(el, 'principals')).toHaveLength(0);
  });

  it('shows candidate counts for an ambiguous principal without choosing one', async () => {
    const { harness, http } = await open('/principals?outcome=AMBIGUOUS');
    http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
    const el = await settle(harness);
    expect(rows(el, 'principals')[0].textContent).toContain('2 candidates');
  });

  it('lists references separately and labels them as references', async () => {
    const { harness, http } = await open('/principals?entity=PRINCIPAL_REFERENCE');
    http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
    const el = await settle(harness);
    expect(el.querySelector('h2')?.textContent).toBe('Principal references');
    expect(rows(el, 'principals')).toHaveLength(references().length);
    expect(rows(el, 'principals')[0].textContent).toContain('Kubernetes user reference');
  });

  it('shares one listing request between the list views', async () => {
    const { harness, http } = await open('/principals');
    http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
    await settle(harness);
    await harness.navigateByUrl('/identities');
    TestBed.tick();
    http.expectNone(IDENTITY_INVENTORY_URL);
    expect(rows(await settle(harness), 'identities')).toHaveLength(2);
  });

  it('clears the listing when the session ends', async () => {
    const { harness, http, auth } = await open('/principals');
    http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
    await settle(harness);
    const store = TestBed.inject(InventoryStore);
    expect(store.inventory.hasValue()).toBe(true);
    await auth.service.signOut();
    TestBed.tick();
    expect(store.inventory.hasValue()).toBe(false);
    http.verify();
  });
});

describe('Identity detail page', () => {
  it('requests the identity with an encoded parameter and shows its associations', async () => {
    const { harness, http } = await open(`/identities/detail?id=${ID_ALICE}`);
    const req = http.expectOne((r) => r.url === '/api/v1/admin/identity/identity');
    expect(req.request.method).toBe('GET');
    expect(req.request.urlWithParams).toContain(`id=${encodeURIComponent(ID_ALICE)}`);
    req.flush(identityDetail());
    const el = await settle(harness);
    expect(q(el, 'identity-id')?.textContent).toBe(ID_ALICE);
    expect(rows(el, 'associations')[0].textContent).toContain('Confirmed');
    expect(q(el, 'employment')?.textContent).toContain('active');
    expect(all(el, '[data-testid="claimant-group"]')).toHaveLength(1);
  });

  it('sends no request for a malformed identifier', async () => {
    const { harness, http } = await open('/identities/detail?id=not-an-id');
    const el = await settle(harness);
    expect(q(el, 'invalid-id')).not.toBeNull();
    http.verify();
  });

  it('explains a 404 without asserting deletion', async () => {
    const { harness, http } = await open(`/identities/detail?id=${ID_ALICE}`);
    http.expectOne((r) => r.url === '/api/v1/admin/identity/identity').flush(null, { status: 404, statusText: 'Not Found' });
    const el = await settle(harness);
    expect(q(el, 'api-error')?.textContent).toContain('does not mean that it was deleted');
  });
});

describe('Principal detail page', () => {
  const url = (r: { source: string; type: string; nativeId: string }) =>
    `/principals/detail?source=${r.source}&type=${encodeURIComponent(r.type)}&nativeId=${encodeURIComponent(r.nativeId)}`;

  it('shows the classification, the association and undetermined ownership', async () => {
    const { harness, http } = await open(url(ALICE_AD));
    const req = http.expectOne((r) => r.url === PRINCIPAL_DETAIL_URL);
    expect(req.request.params.get('nativeId')).toBe(ALICE_AD.nativeId);
    req.flush(principalDetail(0));
    const el = await settle(harness);
    expect(q(el, 'entity-heading')?.textContent).toBe('Principal');
    expect(q(el, 'reference-notice')).toBeNull();
    expect(q(el, 'definitive')?.textContent).toBe('Yes');
    expect(q(el, 'ownership')?.textContent).toContain('Undetermined');
    expect(q(el, 'association-reasons')?.textContent).toContain('trusted binding');
  });

  it('lists candidates of an ambiguous principal as unconfirmed', async () => {
    const { harness, http } = await open(url(ALICE_AD));
    http.expectOne((r) => r.url === PRINCIPAL_DETAIL_URL).flush(principalDetail(2));
    const el = await settle(harness);
    expect(q(el, 'definitive')?.textContent).toBe('No');
    expect(rows(el, 'candidates')).toHaveLength(2);
    expect(el.textContent).toContain('not confirmed; the console does not choose');
  });

  it('keeps several presented values, and the parts of a reference, visibly apart', async () => {
    const { harness, http } = await open(url(ALICE_AD));
    const doc = principalDetail(2);
    const principal = { ...doc.principal, association: { ...doc.principal.association, identifierValues: ['E-19', 'E-73'] } };
    const group = { key: 'g-1', source: 'ad-lab', identityId: null, value: 'E-73', claimants: [ALICE_AD] };
    http.expectOne((r) => r.url === PRINCIPAL_DETAIL_URL).flush({ ...doc, principal, claimantGroups: [group] });
    const el = await settle(harness);
    expect(all(el, '[data-testid="presented-value"]').map((e) => e.textContent)).toEqual(['E-19', 'E-73']);
    expect(el.textContent).toContain('E-19, E-73');
    expect(el.querySelector('[data-testid="claimant-group"] a.ref')?.textContent).toContain('ad-lab / ad.user');
  });

  it('presents a Kubernetes reference as a reference, not a principal', async () => {
    const { harness, http } = await open(url(K8S_REF));
    const doc: PrincipalDetailDocument = { context: principalDetail().context, principal: references()[0], claimantGroups: [] };
    http.expectOne((r) => r.url === PRINCIPAL_DETAIL_URL).flush(doc);
    const el = await settle(harness);
    expect(q(el, 'entity-heading')?.textContent).toBe('Principal reference');
    expect(q(el, 'reference-notice')?.textContent).toContain('not an observed principal');
    expect(q(el, 'reference')?.textContent).toContain('Not stated by the binding');
    expect(all(el, '[data-testid="bindings"] li')).toHaveLength(1);
  });

  it('sends no request when a key is missing or malformed', async () => {
    const { harness, http } = await open('/principals/detail?source=ad-lab&type=ad.user');
    expect(q(await settle(harness), 'invalid-ref')).not.toBeNull();
    await harness.navigateByUrl('/principals/detail?source=../x&type=ad.user&nativeId=S-1');
    expect(q(await settle(harness), 'invalid-ref')).not.toBeNull();
    http.verify();
  });
});

describe('Unknown routes', () => {
  it('shows a not-found page without calling the API', async () => {
    const { harness, http } = await open('/no-such-page');
    expect(q(await settle(harness), 'not-found')).not.toBeNull();
    http.verify();
  });
});

describe('Keyboard access', () => {
  it('makes every horizontally scrollable table a labelled, focusable region', async () => {
    for (const [url, flushUrl, doc] of [
      ['/overview', IDENTITY_SUMMARY_URL, summary()],
      ['/principals', IDENTITY_INVENTORY_URL, inventory()],
    ] as const) {
      TestBed.resetTestingModule();
      const { harness, http } = await open(url);
      http.expectOne(flushUrl).flush(doc);
      const el = await settle(harness);
      const regions = all(el, '.table-scroll');
      expect(regions.length).toBeGreaterThan(0);
      for (const region of regions) {
        expect(region.getAttribute('tabindex')).toBe('0');
        expect(region.getAttribute('role')).toBe('region');
        expect(region.getAttribute('aria-label')).toMatch(/scrollable$/);
      }
      expect(all(el, 'table').every((t) => t.closest('.table-scroll') !== null || t.closest('.columns') !== null)).toBe(true);
    }
  });
});

describe('Hostile and multi-valued data', () => {
  it('renders observed strings as text, never as markup', async () => {
    const hostile = '<img src=x onerror="alert(1)">';
    const { harness, http } = await open('/principals');
    const doc = inventory();
    doc.principals[3].ref = { ...doc.principals[3].ref, nativeId: hostile }; // the fixture shares this object with other tests
    http.expectOne(IDENTITY_INVENTORY_URL).flush(doc);
    const el = await settle(harness);
    expect(el.querySelector('img')).toBeNull();
    expect(el.textContent).toContain(hostile);
  });

  it('lists every service account a reference may name, selecting none', async () => {
    const { harness, http } = await open('/principals/detail?source=k8s-lab&type=k8s.subject&nativeId=x');
    const r = references()[0];
    r.reference = {
      kind: 'ServiceAccount',
      name: 'builder',
      namespace: null,
      apiGroup: null,
      bindings: [],
      serviceAccounts: [
        { serviceAccount: { source: 'k8s-lab', type: 'k8s.serviceaccount', nativeId: 'uid-1' }, state: 'UNCERTAIN', applicability: 'UNCERTAIN', endpointResolved: true, endpointApplicability: 'CONTEMPORARY' },
        { serviceAccount: { source: 'k8s-lab', type: 'k8s.serviceaccount', nativeId: 'uid-2' }, state: 'HISTORICAL', applicability: 'HISTORICAL_ONLY', endpointResolved: false, endpointApplicability: null },
      ],
    };
    http.expectOne((req) => req.url === PRINCIPAL_DETAIL_URL).flush({ context: principalDetail().context, principal: r, claimantGroups: [] });
    const el = await settle(harness);
    const links = rows(el, 'service-account-links');
    expect(links).toHaveLength(2);
    expect(links[1].textContent).toContain('Not resolved');
    expect(links[1].textContent).toContain('Historical only');
    expect(q(el, 'bindings')?.textContent).toContain('None in this evaluation');
  });

  it('issues GET requests only, across every view', async () => {
    const { harness, http } = await open('/overview');
    const seen: string[] = [];
    const take = () => http.match(() => true).forEach((req) => seen.push(req.request.method));
    take();
    for (const url of ['/identities', '/principals', `/identities/detail?id=${ID_ALICE}`, '/principals/detail?source=ad-lab&type=ad.user&nativeId=S-1', '/sources', '/sources/ad-lab', '/session']) {
      await harness.navigateByUrl(url);
      TestBed.tick();
      take();
    }
    expect(seen.length).toBeGreaterThanOrEqual(7);
    expect(new Set(seen)).toEqual(new Set(['GET']));
  });
});
