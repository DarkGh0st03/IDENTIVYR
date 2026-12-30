/*
 * Concurrent requests and late answers (M1.5 closing review, mandate n. 3, D.1). A request A is started, another
 * request B is refused (401 or 403), and A then completes with data: A's data must not be shown after the
 * refusal, nor carried into a later session. The shared listing (InventoryStore) and the page resources
 * (overview, identity detail, source list, session view) are checked separately. Deterministic: every answer is
 * flushed explicitly through the HTTP testing backend.
 */
import { HttpBackend } from '@angular/common/http';
import { TestBed } from '@angular/core/testing';
import { Route, Router } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { ID_ALICE, identityDetail, inventory, summary } from '../../testing/identity-fixtures';
import { LAB_SESSION, LAB_SOURCES } from '../../testing/lab-documents';
import { open, q, rows, settle } from '../../testing/page-harness';
import { routes } from '../app.routes';
import { ADMIN_SESSION_URL } from '../session.page';
import { IDENTITY_DETAIL_URL, IDENTITY_INVENTORY_URL, IDENTITY_SUMMARY_URL, PROJECTION_SOURCES_URL } from './identity-api';
import { InventoryStore } from './inventory.store';

const FORBIDDEN = { status: 403, statusText: 'Forbidden' };
const UNAUTHORIZED = { status: 401, statusText: 'Unauthorized' };

/** Renders without waiting for stability: a request deliberately left in flight would keep the app unstable. */
function render(harness: RouterTestingHarness): HTMLElement {
  TestBed.tick();
  harness.detectChanges();
  return harness.routeNativeElement as HTMLElement;
}

describe('Concurrent requests and late answers', () => {
  it('a listing request in flight when another request is refused is withdrawn, and its late answer is never shown', async () => {
    const { harness, http } = await open('/principals');
    const listing = http.expectOne(IDENTITY_INVENTORY_URL);
    await harness.navigateByUrl(`/identities/detail?id=${ID_ALICE}`);
    TestBed.tick();
    http.expectOne((r) => r.url === IDENTITY_DETAIL_URL).flush({}, FORBIDDEN);
    render(harness);
    expect(listing.cancelled).toBe(true);
    await harness.navigateByUrl('/principals');
    TestBed.tick();
    expect(rows(render(harness), 'principals')).toHaveLength(0);
    expect(TestBed.inject(InventoryStore).inventory.hasValue()).toBe(false);
    http.expectOne(IDENTITY_INVENTORY_URL).flush({}, FORBIDDEN); // it asks again, once
    const el = await settle(harness);
    expect(rows(el, 'principals')).toHaveLength(0);
    expect(q(el, 'api-error')?.textContent).toContain('403');
    http.expectNone(IDENTITY_INVENTORY_URL);
  });

  it('a listing request of an ended session never fills the listing of the next session', async () => {
    const { harness, http, auth } = await open('/principals');
    const first = http.expectOne(IDENTITY_INVENTORY_URL);
    await auth.service.signOut();
    TestBed.tick();
    expect(first.cancelled).toBe(true);
    auth.state.set(true); // a new sign-in
    TestBed.tick();
    await harness.navigateByUrl('/identities');
    TestBed.tick();
    const second = http.expectOne(IDENTITY_INVENTORY_URL);
    expect(second.cancelled).toBe(false);
    let el = render(harness);
    expect(rows(el, 'identities')).toHaveLength(0); // nothing until the new session's own answer
    second.flush(inventory());
    el = await settle(harness);
    expect(rows(el, 'identities')).toHaveLength(2);
  });

  for (const [name, refusal] of [['403', FORBIDDEN], ['401', UNAUTHORIZED]] as const) {
    it(`a page request in flight when the listing is refused with ${name} does not show its late answer`, async () => {
      const { harness, http } = await open('/principals');
      const listing = http.expectOne(IDENTITY_INVENTORY_URL); // still in flight
      await harness.navigateByUrl('/overview');
      TestBed.tick();
      const page = http.expectOne(IDENTITY_SUMMARY_URL);
      listing.flush({}, refusal);
      render(harness);
      expect(page.cancelled).toBe(true); // withdrawn by the refusal
      if (!page.cancelled) {
        page.flush(summary());
      }
      const el = await settle(harness);
      expect(q(el, 'evaluation')).toBeNull();
      expect(el.textContent).toContain(name);
    });
  }

  it('a detail request in flight when another request is refused does not show its late answer', async () => {
    const { harness, http } = await open('/principals');
    const listing = http.expectOne(IDENTITY_INVENTORY_URL);
    await harness.navigateByUrl(`/identities/detail?id=${ID_ALICE}`);
    TestBed.tick();
    const page = http.expectOne((r) => r.url === IDENTITY_DETAIL_URL);
    listing.flush({}, FORBIDDEN);
    render(harness);
    expect(page.cancelled).toBe(true); // withdrawn by the refusal
    if (!page.cancelled) {
      page.flush(identityDetail());
    }
    const el = await settle(harness);
    expect(q(el, 'identity-id')).toBeNull();
    expect(el.textContent).toContain('403');
  });

  it('the source list and the session view do not show a late answer after a refusal', async () => {
    for (const [url, path, marker] of [
      [PROJECTION_SOURCES_URL, '/sources', 'sources'],
      [ADMIN_SESSION_URL, '/session', 'admin-session'],
    ] as const) {
      TestBed.resetTestingModule();
      const { harness, http } = await open('/principals');
      const listing = http.expectOne(IDENTITY_INVENTORY_URL);
      await harness.navigateByUrl(path);
      TestBed.tick();
      const page = http.expectOne(url);
      listing.flush({}, UNAUTHORIZED);
      render(harness);
      expect(page.cancelled).toBe(true); // withdrawn by the refusal
      if (!page.cancelled) {
        page.flush(url === ADMIN_SESSION_URL ? LAB_SESSION : LAB_SOURCES);
      }
      const el = await settle(harness);
      expect(q(el, marker)).toBeNull();
      expect(el.textContent).toContain('401');
    }
  });

  it('while a 401 stands a page sends no request; a new sign-in clears it', async () => {
    const { harness, http, auth } = await open('/overview');
    http.expectOne(IDENTITY_SUMMARY_URL).flush({}, UNAUTHORIZED);
    let el = await settle(harness);
    expect(q(el, 'api-error')?.textContent).toContain('401');
    expect(q(el, 'retry')).toBeNull(); // a refusal is not retried automatically or by a button
    await harness.navigateByUrl('/session');
    el = await settle(harness);
    http.expectNone(ADMIN_SESSION_URL);
    expect(q(el, 'api-error')?.textContent).toContain('401');
    await auth.service.signOut();
    TestBed.tick();
    auth.state.set(true); // signed in again
    TestBed.tick();
    await harness.navigateByUrl('/overview');
    render(harness);
    http.expectOne(IDENTITY_SUMMARY_URL).flush(summary());
    el = await settle(harness);
    expect(q(el, 'evaluation')).not.toBeNull();
    expect(q(el, 'api-error')).toBeNull();
  });

  it('a 403 is of the page that got it: it asks nothing more, and another page asks for itself, once', async () => {
    const { harness, http } = await open('/overview');
    http.expectOne(IDENTITY_SUMMARY_URL).flush({}, FORBIDDEN);
    let el = await settle(harness);
    await harness.navigateByUrl('/overview?x=1');
    el = await settle(harness);
    http.expectNone(IDENTITY_SUMMARY_URL);
    expect(q(el, 'api-error')?.textContent).toContain('403');
    const asked = vi.spyOn(TestBed.inject(HttpBackend), 'handle');
    await harness.navigateByUrl('/session');
    render(harness);
    expect(asked.mock.calls.map(([r]) => r.url)).toEqual([ADMIN_SESSION_URL]); // and the page that is left asks nothing
    http.expectOne(ADMIN_SESSION_URL).flush(LAB_SESSION);
    el = await settle(harness);
    expect(q(el, 'admin-session')).not.toBeNull();
    expect(q(el, 'api-error')).toBeNull();
  });

  it('a refused page that is left does not ask again on the way, where its refusal would close the next one', async () => {
    const { harness, http } = await open('/posture');
    harness.fixture.autoDetectChanges();
    // As in a browser, where the next page has to be fetched first.
    const slowly = (route: Route): Route => ({
      ...route,
      loadComponent: async () => {
        await new Promise((go) => setTimeout(go, 20));
        return import('./sources.page').then((m) => m.SourcesPage);
      },
    });
    TestBed.inject(Router).resetConfig(routes.map((route) => (route.path === 'sources' ? slowly(route) : route)));
    http.match(() => true).find((r) => !r.cancelled)!.flush({}, FORBIDDEN);
    await harness.fixture.whenStable();
    const asked = vi.spyOn(TestBed.inject(HttpBackend), 'handle');
    await harness.navigateByUrl('/sources');
    TestBed.tick();
    expect(asked.mock.calls.map(([r]) => r.url)).toEqual([PROJECTION_SOURCES_URL]);
    http.expectOne(PROJECTION_SOURCES_URL).flush(LAB_SOURCES);
    expect(q(await settle(harness), 'sources')).not.toBeNull();
  });

  it('a page answer that arrives before any refusal stays shown (positive control)', async () => {
    const { harness, http } = await open('/overview');
    http.expectOne(IDENTITY_SUMMARY_URL).flush(summary());
    const el = await settle(harness);
    expect(el.textContent).not.toContain('403');
    expect(q(el, 'api-error')).toBeNull();
  });
});
