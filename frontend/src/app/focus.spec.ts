/* Focus after navigation (accessibility review, item D): the real routes inside the application shell. */
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { Router, provideRouter, withComponentInputBinding } from '@angular/router';
import { fakeAuth } from '../testing/fake-auth';
import { App } from './app';
import { routes } from './app.routes';
import { AuthService } from './auth/auth.service';

async function shell() {
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(),
      provideHttpClientTesting(),
      provideRouter(routes, withComponentInputBinding()),
      { provide: AuthService, useValue: fakeAuth(true).service },
    ],
  });
  const fixture = TestBed.createComponent(App);
  document.body.appendChild(fixture.nativeElement);
  const router = TestBed.inject(Router);
  const go = async (url: string) => {
    await router.navigateByUrl(url);
    await fixture.whenStable();
    await new Promise((resolve) => setTimeout(resolve));
  };
  return { fixture, go, el: fixture.nativeElement as HTMLElement };
}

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
