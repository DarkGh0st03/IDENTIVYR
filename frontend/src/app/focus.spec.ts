/* Focus after navigation (accessibility review, item D): the real routes inside the application shell. */
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { Router, provideRouter, withComponentInputBinding } from '@angular/router';
import { ATTEMPT_RECORDED, LATEST_2, PAST_1 } from '../testing/evaluation-history-documents';
import { fakeAuth } from '../testing/fake-auth';
import { LEAVER, LEAVER_DOCUMENT } from '../testing/governance-documents';
import { ALICE_AD, BOB_AD, ID_ALICE, K8S_REF, identityDetail, inventory, principalDetail, principals, references, summary } from '../testing/identity-fixtures';
import { LAB_SESSION, LAB_SOURCES, LAB_SOURCE_DETAIL } from '../testing/lab-documents';
import { LIST, VERIFYING } from '../testing/remediation-documents';
import { App } from './app';
import { routes } from './app.routes';
import { AuthService } from './auth/auth.service';
import { SessionRoles } from './auth/session-roles';
import { IdentityRecord, IdentityInventoryDocument, PrincipalRef } from './identity/identity.models';
import { PAGE_SIZE } from './identity/view-model';

/** An administrator, whose roles are not asked for. */
const knownRoles = { reads: () => true, audits: () => true, whyNotAct: () => null, home: () => '/overview', load: () => Promise.resolve() };

async function shell() {
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(),
      provideHttpClientTesting(),
      provideRouter(routes, withComponentInputBinding()),
      { provide: AuthService, useValue: fakeAuth(true).service },
      { provide: SessionRoles, useValue: knownRoles },
    ],
  });
  const fixture = TestBed.createComponent(App);
  document.body.appendChild(fixture.nativeElement);
  const router = TestBed.inject(Router);
  const go = async (url: string) => {
    await router.navigateByUrl(url);
    // Not whenStable(): it would wait for the answer of the page.
    TestBed.tick();
    await new Promise((resolve) => setTimeout(resolve));
  };
  const http = TestBed.inject(HttpTestingController);
  /** Answers the only request under way: a document, or the status of a failure. */
  const answer = async (body: object | number) => {
    TestBed.tick();
    const request = http.expectOne(() => true);
    if (typeof body === 'number') request.flush(null, { status: body, statusText: 'x' });
    else request.flush(body);
    await fixture.whenStable();
  };
  return { fixture, go, http, answer, el: fixture.nativeElement as HTMLElement };
}

const focused = () => document.activeElement as HTMLElement;
const words = (e: Element | null) => (e?.textContent ?? '').replace(/\s+/g, ' ').trim();
/** What the keyboard does: a disabled or missing button cannot be pressed. */
function press(el: HTMLElement, id: string) {
  const button = el.querySelector<HTMLButtonElement>(`[data-testid="${id}"]`)!;
  button.focus();
  expect(focused()).toBe(button);
  button.click();
}
/** The browser takes the focus away from a button that goes off; the simulated one does not. */
const lost = () => focused() === document.body || !focused().isConnected || (focused() as HTMLButtonElement).disabled === true;

const principalUrl = (r: PrincipalRef) =>
  `/principals/detail?source=${r.source}&type=${encodeURIComponent(r.type)}&nativeId=${encodeURIComponent(r.nativeId)}`;
const FINDING_URL = `/findings/detail?id=${encodeURIComponent(LEAVER.id)}`;

describe('Focus after navigation', () => {
  afterEach(() => document.body.querySelectorAll('idv-root').forEach((e) => e.remove()));

  it('moves the focus to the heading of the new page, without adding it to the tab order', async () => {
    const { go } = await shell();
    await go('/unknown-a');
    await go('/no-such-page');
    const active = document.activeElement as HTMLElement;
    expect(active.tagName).toBe('H2');
    expect(active.textContent).toContain('Page not found');
    expect(active.getAttribute('tabindex')).toBe('-1');
  });

  it('keeps the focus where it is when only the query parameters change', async () => {
    const { go, el } = await shell();
    await go('/unknown-a');
    await go('/no-such-page');
    const signOut = el.querySelector<HTMLButtonElement>('[data-testid="sign-out"]')!;
    signOut.focus();
    await go('/no-such-page?page=2');
    expect(document.activeElement).toBe(signOut);
  });

  it('does not take the focus on the first page shown', async () => {
    const { go } = await shell();
    await go('/no-such-page');
    expect(document.activeElement?.tagName).not.toBe('H2');
  });
});

describe('Focus on a page that waits for its document', () => {
  afterEach(() => document.body.querySelectorAll('idv-root').forEach((e) => e.remove()));

  const reference = { ...principalDetail(), principal: references()[0], claimantGroups: [] };
  it.each([
    ['a finding', FINDING_URL, 'Finding', LEAVER_DOCUMENT, /^G01: ./],
    ['a finding that cannot be read', FINDING_URL, 'Finding', 404, /^Finding$/],
    ['a principal', principalUrl(ALICE_AD), 'Principal', principalDetail(0), /^Principal$/],
    ['a principal that cannot be read', principalUrl(ALICE_AD), 'Principal', 404, /^Principal$/],
    ['a principal reference', principalUrl(K8S_REF), 'Principal', reference, /^Principal reference$/],
  ])('stays on the one heading when %s arrives', async (_, url, before, document, after) => {
    const { go, el, answer } = await shell();
    await go('/no-such-page');
    await go(url);
    const heading = focused();
    expect(heading.tagName).toBe('H2');
    expect(words(heading)).toBe(before);
    expect(heading.getAttribute('tabindex')).toBe('-1');
    await answer(document);
    expect(focused()).toBe(heading);
    expect(heading.isConnected).toBe(true);
    expect(words(heading)).toMatch(after);
    expect(el.querySelectorAll('#main h2')).toHaveLength(1);
  });

  it('goes to the heading when a principal leads to another one, whose link goes away with the page of before', async () => {
    const { go, el, answer } = await shell();
    await go(principalUrl(ALICE_AD));
    expect(focused().tagName).not.toBe('H2');
    await answer(principalDetail(0));
    el.querySelector<HTMLElement>('[data-testid="sign-out"]')!.focus();
    await go(principalUrl(BOB_AD));
    const heading = focused();
    expect(heading.tagName).toBe('H2');
    await answer(principalDetail(1));
    expect(focused()).toBe(heading);
    expect(heading.isConnected).toBe(true);
  });
});

describe('Focus when the pressed button goes away', () => {
  afterEach(() => document.body.querySelectorAll('idv-root').forEach((e) => e.remove()));

  it.each([
    ['/overview', 'Identity inventory overview', summary()],
    ['/identities', 'Organizational identities', inventory()],
    ['/principals', 'Principals', inventory()],
    [`/identities/detail?id=${ID_ALICE}`, 'Organizational identity', identityDetail()],
    [principalUrl(ALICE_AD), 'Principal', principalDetail(0)],
    ['/sources', 'Sources', LAB_SOURCES],
    [`/sources/${LAB_SOURCE_DETAIL.source.source}`, 'Source ', LAB_SOURCE_DETAIL],
    ['/session', 'Administrative session', LAB_SESSION],
    [FINDING_URL, 'G01: ', LEAVER_DOCUMENT],
  ])('a retry on %s leaves it on the heading', async (url, title, document) => {
    const { go, el, answer } = await shell();
    await go(url);
    await answer(503);
    press(el, 'retry');
    await answer(document);
    expect(el.querySelector('[data-testid="api-error"]')).toBeNull();
    expect(focused().tagName).toBe('H2');
    expect(focused().isConnected).toBe(true);
    expect(words(focused())).toContain(title);
  });

  it.each([
    ['/findings/evaluation', 'Latest evaluation', LATEST_2],
    ['/findings/evaluations/1', 'Evaluation', PAST_1],
  ])('a retry on %s leaves it on the answer', async (url, name, document) => {
    const { go, el, http, answer } = await shell();
    await go(url);
    http.match((r) => r.url.endsWith('/attempts')).forEach((r) => r.flush(ATTEMPT_RECORDED));
    await answer(503);
    press(el, 'retry');
    await answer(document);
    expect(el.querySelector('[data-testid="api-error"]')).toBeNull();
    expect(focused()).toBe(el.querySelector('[data-testid="results"]'));
    expect(focused().getAttribute('role')).toBe('region');
    expect(focused().getAttribute('tabindex')).toBe('-1');
    expect(focused().getAttribute('aria-label')).toBe(name);
  });

  it.each([
    ['/overview', 'reload', summary()],
    ['/identities', 'reload', inventory()],
    ['/principals', 'reload', inventory()],
    ['/sources', 'read-again', LAB_SOURCES],
    ['/corrections', 'read-again', LIST],
    [`/corrections/detail?id=${VERIFYING.summary.operation}`, 'read-again', VERIFYING],
  ])('a new reading of %s that fails, and one that succeeds, leave it on the heading', async (url, id, document) => {
    const { go, el, answer } = await shell();
    await go(url);
    await answer(document);
    press(el, id);
    await answer(document);
    expect(focused().tagName).toBe('H2');
    press(el, id);
    await answer(503);
    expect(el.querySelector('[data-testid="api-error"]')).not.toBeNull();
    expect(focused().tagName).toBe('H2');
    expect(focused().isConnected).toBe(true);
  });

  /** Three pages of rows. */
  const many = <T>(one: T, change: (copy: T, i: number) => void) =>
    Array.from({ length: PAGE_SIZE * 2 + 1 }, (_, i) => {
      const copy = structuredClone(one);
      change(copy, i);
      return copy;
    });
  const PRINCIPALS: IdentityInventoryDocument = { ...inventory(), principals: many(principals()[0], (p, i) => (p.ref = { ...p.ref, nativeId: `S-${i}` })) };
  const IDENTITIES: IdentityInventoryDocument = {
    ...inventory(),
    identities: many<IdentityRecord>(inventory().identities[0], (r, i) => (r.identityId = `idv-identity:v1:${String(i).padStart(32, '0')}`)),
  };

  it.each([
    ['/principals', PRINCIPALS],
    ['/identities', IDENTITIES],
  ])('the last and the first page of %s leave it between the buttons, and the others on the button', async (url, document) => {
    const { fixture, go, el, answer } = await shell();
    await go(url);
    await answer(document);
    const turn = async (id: string, page: string, stays: boolean) => {
      press(el, id);
      await fixture.whenStable();
      await new Promise((resolve) => setTimeout(resolve));
      const place = el.querySelector<HTMLElement>('[data-testid="place"]')!;
      expect(words(place)).toBe(page);
      expect(lost()).toBe(false);
      expect(focused()).toBe(stays ? el.querySelector(`[data-testid="${id}"]`) : place);
      expect(place.getAttribute('tabindex')).toBe('-1');
      const off = (button: string) => el.querySelector<HTMLButtonElement>(`[data-testid="${button}"]`)!.disabled;
      expect([off('previous'), off('next')]).toEqual([page.startsWith('Page 1 '), page.startsWith('Page 3 ')]);
    };
    await turn('next', 'Page 2 of 3', true);
    await turn('next', 'Page 3 of 3', false);
    await turn('previous', 'Page 2 of 3', true);
    await turn('previous', 'Page 1 of 3', false);
  });
});
