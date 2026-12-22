/*
 * Query parameters and the debounced search, through the real router and route-to-input binding (M1.5 review,
 * items C.1 and C.2). The timers are real: the search applies after 250 ms, so each wait is 350 ms.
 */
import { TestBed } from '@angular/core/testing';
import { convertToParamMap, Router } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { ID_ALICE, inventory } from '../../testing/identity-fixtures';
import { open, q, rows, settle } from '../../testing/page-harness';
import { IDENTITY_INVENTORY_URL } from './identity-api';
import { queryKey, queryText, repeatedParameters } from './url-state';
import { normalize } from './view-model';

const pause = () => new Promise((resolve) => setTimeout(resolve, 350));
const field = (el: HTMLElement) => el.querySelector<HTMLInputElement>('[data-testid="search"]')!;
const select = (el: HTMLElement, id: string) => el.querySelector<HTMLSelectElement>(`[data-testid="${id}"]`)!;

/** Types like a user: the input event, then the change detection the browser runs after it. */
async function type(harness: RouterTestingHarness, el: HTMLElement, text: string): Promise<void> {
  field(el).value = text;
  field(el).dispatchEvent(new Event('input'));
  await settle(harness);
}

async function listing(url: string): Promise<{ harness: RouterTestingHarness; el: HTMLElement }> {
  const { harness, http } = await open(url);
  http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
  return { harness, el: await settle(harness) };
}

describe('URL parameter policy', () => {
  it('reduces what the router binds to one deterministic value', () => {
    expect(queryText(undefined)).toBe('');
    expect(queryText('a b')).toBe('a b');
    expect(queryText(['first', 'second'])).toBe('first');
    expect(queryText([])).toBe('');
    expect(queryText(7)).toBe('');
    expect(queryKey(undefined)).toBeUndefined();
    expect(queryKey('x')).toBe('x');
    expect(queryKey(['x', 'x'])).toBe('');
    expect(repeatedParameters(convertToParamMap({ q: ['a', 'b'], page: '2' }), ['q', 'page'])).toEqual(['q']);
  });

  it('matches text typed precomposed or decomposed, and ignores surrounding spaces', () => {
    expect(normalize('  Ren\u00e9e ')).toBe(normalize('Rene\u0301e'));
  });

  it('applies the first of a repeated search and says the address repeats it', async () => {
    const { el } = await listing('/identities?q=E-1&q=E-2');
    expect(q(el, 'result-count')?.textContent).toContain('1 of 2 identities');
    expect(field(el).value).toBe('E-1');
    expect(q(el, 'repeated-parameters')?.textContent).toContain('repeats q');
  });

  it('does the same on the principals page, for the search and the page number', async () => {
    const { el } = await listing('/principals?q=alice&q=bob&page=1&page=9');
    expect(q(el, 'repeated-parameters')?.textContent).toContain('repeats q, page');
    expect(field(el).value).toBe('alice');
    expect(q(el, 'result-count')?.textContent).toMatch(/^\d+ of \d+ principals$/);
  });

  it('treats empty parameters as no filter', async () => {
    const { el } = await listing('/identities?q=&outcome=&finding=');
    expect(q(el, 'result-count')?.textContent).toContain('2 of 2 identities');
    expect(field(el).value).toBe('');
    expect(select(el, 'filter-outcome').value).toBe('');
    expect(q(el, 'repeated-parameters')).toBeNull();
  });

  it('keeps an unknown value visible as the filter and reports no match, never an empty evaluation', async () => {
    const { el } = await listing('/principals?currency=NOT_A_CURRENCY');
    expect(select(el, 'filter-currency').value).toBe('NOT_A_CURRENCY');
    expect(rows(el, 'principals')).toHaveLength(0);
    expect(q(el, 'empty')?.textContent).toContain('Nothing matches these filters');
  });

  it('reports no match for an incoherent combination (references have no association outcome)', async () => {
    const { el } = await listing('/principals?entity=PRINCIPAL_REFERENCE&outcome=CONFIRMED');
    expect(q(el, 'empty')?.textContent).toContain('Nothing matches these filters');
  });

  it('refuses a repeated record key without sending a request', async () => {
    const { harness, http } = await open(`/identities/detail?id=${ID_ALICE}&id=${ID_ALICE}`);
    const el = await settle(harness);
    expect(q(el, 'invalid-id')).not.toBeNull();
    http.verify();
  });

  it('refuses a repeated principal key part without sending a request', async () => {
    const { harness, http } = await open('/principals/detail?source=ad-lab&source=ad-lab&type=ad.user&nativeId=x');
    await settle(harness);
    http.verify();
  });
});

describe('Debounced search', () => {
  it('applies the typed text once, after the pause', async () => {
    const { harness, el } = await listing('/identities');
    await type(harness, el, 'E-1');
    expect(TestBed.inject(Router).url).toBe('/identities');
    await pause();
    await settle(harness);
    expect(TestBed.inject(Router).url).toBe('/identities?q=E-1');
    expect(q(el, 'result-count')?.textContent).toContain('1 of 2 identities');
  });

  it('does not restore a pending search after the filters are reset', async () => {
    const { harness, el } = await listing('/identities');
    await type(harness, el, 'E-1');
    (q(el, 'reset') as HTMLButtonElement).click();
    await pause();
    await settle(harness);
    expect(TestBed.inject(Router).url).toBe('/identities');
    expect(field(el).value).toBe('');
    expect(q(el, 'result-count')?.textContent).toContain('2 of 2 identities');
  });

  it('does not restore a pending search after a reset that keeps the reference view', async () => {
    const { harness, el } = await listing('/principals?entity=PRINCIPAL_REFERENCE&q=x');
    await type(harness, el, 'alice');
    (q(el, 'reset') as HTMLButtonElement).click();
    await pause();
    await settle(harness);
    expect(TestBed.inject(Router).url).toBe('/principals?entity=PRINCIPAL_REFERENCE');
    expect(field(el).value).toBe('');
  });

  it('carries a pending search with another filter change, in one navigation', async () => {
    const { harness, el } = await listing('/identities');
    const router = TestBed.inject(Router);
    await type(harness, el, 'E-2');
    const outcome = select(el, 'filter-outcome');
    outcome.value = 'NONE';
    outcome.dispatchEvent(new Event('change'));
    await settle(harness);
    expect(router.url).toBe('/identities?outcome=NONE&q=E-2');
    await pause();
    await settle(harness);
    expect(router.url).toBe('/identities?outcome=NONE&q=E-2');
  });

  it('drops a pending search when another navigation happens first (back, forward, paging)', async () => {
    const { harness, el } = await listing('/identities?outcome=NONE');
    const router = TestBed.inject(Router);
    await type(harness, el, 'E-1');
    await router.navigateByUrl('/identities?page=1');
    await pause();
    await settle(harness);
    expect(router.url).toBe('/identities?page=1');
    // The field shows the filter that applies, not text that no longer will.
    expect(field(el).value).toBe('');
  });

  it('never navigates from a page that was left while a search was pending', async () => {
    const { harness, el } = await listing('/identities');
    const router = TestBed.inject(Router);
    await type(harness, el, 'E-1');
    await router.navigateByUrl('/session');
    await pause();
    // No settle: the session page's own request is left pending; only the URL matters here.
    expect(router.url).toBe('/session');
  });
});
