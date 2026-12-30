import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { Router, provideRouter, withComponentInputBinding } from '@angular/router';
import { fakeAuth } from '../../testing/fake-auth';
import { LAB_SESSION } from '../../testing/lab-documents';
import { App } from '../app';
import { routes } from '../app.routes';
import { authInterceptor } from './auth.interceptor';
import { AuthService } from './auth.service';
import { SessionRoles } from './session-roles';

const SESSION = '/api/v1/admin/session';
const READING = ['Overview', 'Posture', 'Identities', 'Principals', 'Non-human identities', 'Credentials', 'Relations', 'Access', 'Findings', 'Corrections', 'Sources'];

async function open(url: string, session: readonly string[] | number | 'none', signedIn = true) {
  const auth = fakeAuth(signedIn);
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(withInterceptors([authInterceptor])),
      provideHttpClientTesting(),
      provideRouter(routes, withComponentInputBinding()),
      { provide: AuthService, useValue: auth.service },
    ],
  });
  const fixture = TestBed.createComponent(App);
  const http = TestBed.inject(HttpTestingController);
  const router = TestBed.inject(Router);
  const gone = router.navigateByUrl(url);
  await turn();
  if (session !== 'none') {
    const request = http.expectOne(SESSION);
    if (typeof session === 'number') request.flush(null, { status: session, statusText: 'x' });
    else request.flush({ ...LAB_SESSION, roles: session });
    await gone;
  }
  await turn();
  const el = fixture.nativeElement as HTMLElement;
  return { auth, http, router, el, menu: () => [...el.querySelectorAll('nav.shell-nav a')].map((a) => a.textContent?.trim()) };
}

async function turn() {
  for (let i = 0; i < 5; i++) {
    TestBed.tick();
    await new Promise((resolve) => setTimeout(resolve));
  }
}

describe('The roles of the session', () => {
  it.each([
    [['platform-viewer'], [...READING, 'Session'], '/overview'],
    [['platform-operator'], [...READING, 'Session'], '/overview'],
    [['platform-auditor'], ['Audit', 'Session'], '/audit'],
    [['platform-admin'], [...READING, 'Audit', 'Session'], '/overview'],
    [['platform-auditor', 'platform-viewer'], [...READING, 'Audit', 'Session'], '/overview'],
    [[], ['Session'], '/overview'],
  ])('%j sees the pages that the core gives it, and starts from one of them', async (roles, pages, first) => {
    const p = await open('/', roles);
    expect(p.menu()).toEqual(pages);
    expect(p.router.url).toBe(first);
  });

  it('leave the whole menu when the core does not say them, and only the session when it knows none', async () => {
    const unknown = await open('/', 503);
    expect(unknown.menu()).toEqual([...READING, 'Audit', 'Session']);
    expect(unknown.router.url).toBe('/overview');
    TestBed.resetTestingModule();
    expect((await open('/', 403)).menu()).toEqual(['Session']);
  });

  it('do not close an address that was typed: the core refuses it, and the page says so', async () => {
    const p = await open('/principals', ['platform-auditor']);
    expect(p.router.url).toBe('/principals');
    p.http.expectOne((r) => r.url.startsWith('/api/v1/admin/')).flush(null, { status: 403, statusText: 'Forbidden' });
    await turn();
    expect(p.el.querySelector('[data-testid="api-error"]')?.getAttribute('data-problem')).toBe('forbidden');
  });

  it.each([
    [403, 'This account is signed in, but it has no role in the core.'],
    [['platform-auditor'], 'This account is signed in, but its roles do not give it this page. The page Session shows them.'],
  ])('%j: a refused page says where to look, and not at a page that is refused too', async (session, detail) => {
    const p = await open('/principals', session);
    p.http.match((r) => r.url.startsWith('/api/v1/admin/')).filter((r) => !r.cancelled).forEach((r) => r.flush(null, { status: 403, statusText: 'Forbidden' }));
    await turn();
    expect(p.el.querySelector('[data-testid="api-error"]')?.textContent).toContain(detail);
  });

  it('are asked for once, and again after another sign-in; a late answer is not for the next person', async () => {
    const p = await open('/', 'none');
    const late = p.http.expectOne(SESSION);
    p.auth.state.set(false);
    await turn();
    late.flush({ ...LAB_SESSION, roles: ['platform-auditor'] });
    p.auth.state.set(true);
    await turn();
    expect(p.menu()).toEqual([...READING, 'Audit', 'Session']);
    p.http.expectOne(SESSION).flush({ ...LAB_SESSION, roles: ['platform-viewer'] });
    await turn();
    expect(p.menu()).toEqual([...READING, 'Session']);
    p.http.expectNone(SESSION);
    // Nor is what the last person had for the next one, who sees everything until the core says.
    p.auth.state.set(false);
    await turn();
    p.auth.state.set(true);
    await turn();
    expect(p.menu()).toEqual([...READING, 'Audit', 'Session']);
  });

  it.each([
    [['platform-auditor'], null],
    [['platform-admin'], '/corrections'],
  ])('%j: the audit page links to the corrections only for who reads them', async (roles, link) => {
    const p = await open('/', roles);
    await p.router.navigateByUrl('/audit');
    await turn();
    expect(p.el.querySelector('[data-testid="not-listed"]')?.textContent).toContain('Corrections');
    expect(p.el.querySelector('[data-testid="to-corrections"]')?.getAttribute('href') ?? null).toBe(link);
  });

  it('are not asked for before the sign-in, which returns to the first page of whoever signs in', async () => {
    const p = await open('/', 'none', false);
    p.http.expectNone(SESSION);
    expect(p.router.url).toBe('/overview');
    p.el.querySelector<HTMLButtonElement>('[data-testid="sign-in"]')!.click();
    expect(p.auth.calls.signIn).toEqual([undefined]);
  });

  it.each([
    [['platform-viewer'], /platform-operator/],
    [['platform-operator'], null],
    [['platform-admin'], null],
    [['platform-operator', 'platform-auditor'], /platform-auditor too/],
    [['platform-admin', 'platform-auditor'], /platform-auditor too/],
  ])('%j: why it cannot propose', async (roles, why) => {
    await open('/', roles);
    const said = TestBed.inject(SessionRoles).whyNotAct();
    if (why === null) expect(said).toBeNull();
    else expect(said).toMatch(why);
  });
});
