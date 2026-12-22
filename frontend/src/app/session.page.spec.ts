import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { fakeAuth } from '../testing/fake-auth';
import { AuthService } from './auth/auth.service';
import { ADMIN_SESSION_URL, SessionPage } from './session.page';

function render() {
  TestBed.configureTestingModule({
    providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([]), { provide: AuthService, useValue: fakeAuth(true).service }],
  });
  const fixture = TestBed.createComponent(SessionPage);
  TestBed.tick();
  return { fixture, http: TestBed.inject(HttpTestingController) };
}

const text = (el: HTMLElement, id: string) => el.querySelector(`[data-testid="${id}"]`)?.textContent?.trim();

describe('SessionPage', () => {
  it('shows the session returned by the core API', async () => {
    const { fixture, http } = render();
    http.expectOne(ADMIN_SESSION_URL).flush({
      subject: 'sub-1',
      username: 'idv-admin',
      roles: ['platform-admin'],
      authenticationLevel: 'mfa',
      authenticatedAt: null,
      expiresAt: '2026-12-07T12:00:00Z',
    });
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    expect(text(el, 'session-username')).toBe('idv-admin');
    expect(text(el, 'session-roles')).toBe('platform-admin');
    expect(text(el, 'session-acr')).toBe('mfa');
  });

  it('shows the server refusal for a user without the admin role', async () => {
    const { fixture, http } = render();
    http.expectOne(ADMIN_SESSION_URL).flush(null, { status: 403, statusText: 'Forbidden' });
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="api-error"]')?.getAttribute('data-problem')).toBe('forbidden');
    expect(el.querySelector('[data-testid="admin-session"]')).toBeNull();
  });
});
