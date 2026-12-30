import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { fakeAuth } from '../testing/fake-auth';
import { App } from './app';
import { AuthService } from './auth/auth.service';

async function render(signedIn: boolean, url = '/') {
  const auth = fakeAuth(signedIn);
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(),
      provideHttpClientTesting(),
      provideRouter([{ path: '**', children: [] }]),
      { provide: AuthService, useValue: auth.service },
    ],
  });
  const harness = await RouterTestingHarness.create(url);
  const fixture = TestBed.createComponent(App);
  await fixture.whenStable();
  return { fixture, auth, http: TestBed.inject(HttpTestingController), harness };
}

const q = (el: HTMLElement, id: string) => el.querySelector(`[data-testid="${id}"]`);

describe('App shell', () => {
  it('renders the product name and the build stage', async () => {
    const { fixture } = await render(false);
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('h1')?.textContent).toContain('IDENTIVYR');
    expect(q(el, 'build-stage')?.textContent).toContain('M4');
  });

  it('offers sign-in with the current path as return path and calls no API when signed out', async () => {
    const { fixture, auth, http } = await render(false, '/principals?source=ad-lab');
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('nav')).toBeNull();
    expect(el.querySelector('router-outlet')).toBeNull();
    (q(el, 'sign-in') as HTMLButtonElement).click();
    expect(auth.calls.signIn).toEqual(['/principals?source=ad-lab']);
    http.verify();
  });

  it('shows navigation, the user and sign-out when signed in', async () => {
    const { fixture } = await render(true);
    const el = fixture.nativeElement as HTMLElement;
    const links = [...el.querySelectorAll('nav.shell-nav a')].map((a) => a.textContent?.trim());
    expect(links).toEqual(['Overview', 'Posture', 'Identities', 'Principals', 'Non-human identities', 'Credentials', 'Relations', 'Access', 'Findings', 'Corrections', 'Sources', 'Audit', 'Session']);
    expect(q(el, 'signed-in-as')?.textContent).toContain('idv-admin');
    expect(el.querySelector('router-outlet')).not.toBeNull();
  });

  it('signing out removes navigation and every view', async () => {
    const { fixture, auth } = await render(true);
    const el = fixture.nativeElement as HTMLElement;
    (q(el, 'sign-out') as HTMLButtonElement).click();
    await fixture.whenStable();
    expect(auth.calls.signOut).toBe(1);
    expect(el.querySelector('router-outlet')).toBeNull();
    expect(el.querySelector('nav.shell-nav')).toBeNull();
    expect(q(el, 'sign-in')).not.toBeNull();
  });
});
