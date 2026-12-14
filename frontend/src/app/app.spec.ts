import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { App, ADMIN_SESSION_URL } from './app';
import { AuthService } from './auth/auth.service';

function fakeAuth(signedIn: boolean) {
  return {
    signedIn: signal(signedIn),
    displayName: signal(signedIn ? 'idv-admin' : null),
    error: signal<string | null>(null),
    signIn: vi.fn().mockResolvedValue(undefined),
    signOut: vi.fn().mockResolvedValue(undefined),
    accessToken: () => (signedIn ? 'token' : null),
  };
}

async function render(signedIn: boolean) {
  const auth = fakeAuth(signedIn);
  await TestBed.configureTestingModule({
    imports: [App],
    providers: [provideHttpClient(), provideHttpClientTesting(), { provide: AuthService, useValue: auth }],
  }).compileComponents();
  const fixture = TestBed.createComponent(App);
  // Run effects so the session resource issues its request; do not wait for stability, because a
  // pending request keeps the application unstable until the test flushes it.
  TestBed.tick();
  return { fixture, auth, http: TestBed.inject(HttpTestingController) };
}

function text(element: HTMLElement, testId: string): string | undefined {
  return element.querySelector(`[data-testid="${testId}"]`)?.textContent?.trim();
}

describe('App', () => {
  it('renders the product name and build stage', async () => {
    const { fixture } = await render(false);
    await fixture.whenStable();
    const element = fixture.nativeElement as HTMLElement;

    expect(element.querySelector('h1')?.textContent).toContain('IDENTIVYR');
    expect(text(element, 'build-stage')).toContain('M0.2');
  });

  it('offers sign-in and calls no API when signed out', async () => {
    const { fixture, auth, http } = await render(false);
    await fixture.whenStable();
    const element = fixture.nativeElement as HTMLElement;

    http.expectNone(ADMIN_SESSION_URL);
    expect(element.querySelector('[data-testid="admin-session"]')).toBeNull();
    (element.querySelector('[data-testid="sign-in"]') as HTMLButtonElement).click();
    expect(auth.signIn).toHaveBeenCalledOnce();
  });

  it('shows the session returned by the core API when signed in', async () => {
    const { fixture, http } = await render(true);
    http.expectOne(ADMIN_SESSION_URL).flush({
      subject: 'sub-1',
      username: 'idv-admin',
      roles: ['platform-admin'],
      authenticationLevel: 'mfa',
      authenticatedAt: null,
      expiresAt: '2026-12-07T12:00:00Z',
    });
    await fixture.whenStable();
    const element = fixture.nativeElement as HTMLElement;

    expect(text(element, 'session-username')).toBe('idv-admin');
    expect(text(element, 'session-roles')).toBe('platform-admin');
    expect(text(element, 'session-acr')).toBe('mfa');
  });

  it('shows the server refusal for a signed-in user without the admin role', async () => {
    const { fixture, http } = await render(true);
    http.expectOne(ADMIN_SESSION_URL).flush(null, { status: 403, statusText: 'Forbidden' });
    await fixture.whenStable();
    const element = fixture.nativeElement as HTMLElement;

    expect(text(element, 'session-error')).toContain('403');
    expect(element.querySelector('[data-testid="admin-session"]')).toBeNull();
  });

  it('signs out', async () => {
    const { fixture, auth, http } = await render(true);
    http.expectOne(ADMIN_SESSION_URL).flush(null, { status: 401, statusText: 'Unauthorized' });
    await fixture.whenStable();

    ((fixture.nativeElement as HTMLElement).querySelector('[data-testid="sign-out"]') as HTMLButtonElement).click();
    expect(auth.signOut).toHaveBeenCalledOnce();
  });
});
