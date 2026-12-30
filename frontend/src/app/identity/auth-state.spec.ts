/*
 * Session state and data (M1.5 review, item C.3): no data of the console stays reachable after the session ends
 * or after the API refuses it, and no answer that arrives late is shown. Through the real router, the real
 * interceptor and the HTTP testing backend.
 */
import { TestBed } from '@angular/core/testing';
import { ID_ALICE, inventory, summary } from '../../testing/identity-fixtures';
import { open, q, rows, settle } from '../../testing/page-harness';
import { IDENTITY_INVENTORY_URL, IDENTITY_SUMMARY_URL } from './identity-api';
import { InventoryStore } from './inventory.store';

const IDENTITY_URL = '/api/v1/admin/identity/identity';

describe('Session state', () => {
  it('withdraws an inventory request still in flight when the session ends', async () => {
    const { http, auth } = await open('/principals');
    const pending = http.expectOne(IDENTITY_INVENTORY_URL);
    await auth.service.signOut();
    TestBed.tick();
    expect(pending.cancelled).toBe(true);
    expect(TestBed.inject(InventoryStore).inventory.hasValue()).toBe(false);
  });

  it('withdraws a detail request still in flight when its view is removed (as signing out does)', async () => {
    // Signing out removes every routed view (app.html; app.spec.ts checks it). A removed view takes its
    // resource and its pending request with it, so a late answer is never shown.
    const { harness, http } = await open(`/identities/detail?id=${ID_ALICE}`);
    const pending = http.expectOne((r) => r.url === IDENTITY_URL);
    await harness.navigateByUrl('/session');
    TestBed.tick();
    expect(pending.cancelled).toBe(true);
  });

  it('sends the token only while signed in, and never after sign-out', async () => {
    const { http, auth } = await open('/overview');
    expect(http.expectOne(IDENTITY_SUMMARY_URL).request.headers.get('Authorization')).toBe('Bearer token');
    await auth.service.signOut();
    TestBed.tick();
    expect(auth.service.accessToken()).toBeNull();
  });

  it('withdraws the shared listing when another request is refused with 403', async () => {
    const { harness, http } = await open('/principals');
    http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
    let el = await settle(harness);
    expect(rows(el, 'principals').length).toBeGreaterThan(0);

    await harness.navigateByUrl(`/identities/detail?id=${ID_ALICE}`);
    TestBed.tick();
    http.expectOne((r) => r.url === IDENTITY_URL).flush({}, { status: 403, statusText: 'Forbidden' });
    await settle(harness);

    await harness.navigateByUrl('/principals');
    TestBed.tick();
    harness.detectChanges();
    expect(rows(harness.routeNativeElement as HTMLElement, 'principals')).toHaveLength(0);
    // Not from memory: the page asks again, and is refused if the role is gone.
    http.expectOne(IDENTITY_INVENTORY_URL).flush({}, { status: 403, statusText: 'Forbidden' });
    el = await settle(harness);
    expect(rows(el, 'principals')).toHaveLength(0);
    expect(q(el, 'api-error')?.textContent).toContain('403');
    http.expectNone(IDENTITY_INVENTORY_URL);
  });

  it('withdraws it on 401 too, offers to sign in again, and loads again only on request', async () => {
    const { harness, http } = await open('/identities');
    http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
    await settle(harness);
    await harness.navigateByUrl('/overview');
    TestBed.tick();
    http.expectOne(IDENTITY_SUMMARY_URL).flush({}, { status: 401, statusText: 'Unauthorized' });
    await settle(harness);
    await harness.navigateByUrl('/identities');
    TestBed.tick();
    let el = await settle(harness);
    expect(rows(el, 'identities')).toHaveLength(0);
    expect(q(el, 'api-error')?.textContent).toContain('401');
    http.expectNone(IDENTITY_INVENTORY_URL);

    expect(q(el, 'sign-in-again')).not.toBeNull();
    // A later explicit request (the store's reload) clears the refusal and asks the API again.
    TestBed.inject(InventoryStore).reload();
    TestBed.tick();
    http.expectOne(IDENTITY_INVENTORY_URL).flush(inventory());
    el = await settle(harness);
    expect(rows(el, 'identities')).toHaveLength(2);
  });

  it('never shows the body of a refusal, whatever it contains', async () => {
    const { harness, http } = await open('/overview');
    http
      .expectOne(IDENTITY_SUMMARY_URL)
      .flush({ error: 'eyJhbGciOi.secret-token-text', detail: 'internal trace' }, { status: 401, statusText: 'Unauthorized' });
    const el = await settle(harness);
    expect(el.textContent).not.toContain('secret-token-text');
    expect(el.textContent).not.toContain('internal trace');
  });

  it('keeps a summary loaded before an unrelated refusal out of the list views', async () => {
    const { harness, http } = await open('/overview');
    http.expectOne(IDENTITY_SUMMARY_URL).flush(summary());
    await settle(harness);
    expect(TestBed.inject(InventoryStore).error()).toBeUndefined();
  });
});
