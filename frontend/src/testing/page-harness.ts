/* Router-level harness for page tests: the real routes, a fake signed-in session and the HTTP testing backend. */
import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter, withComponentInputBinding } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { routes } from '../app/app.routes';
import { authInterceptor } from '../app/auth/auth.interceptor';
import { AuthService } from '../app/auth/auth.service';
import { fakeAuth } from './fake-auth';

export async function open(url: string) {
  const auth = fakeAuth(true);
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(withInterceptors([authInterceptor])),
      provideHttpClientTesting(),
      provideRouter(routes, withComponentInputBinding()),
      { provide: AuthService, useValue: auth.service },
    ],
  });
  const harness = await RouterTestingHarness.create();
  await harness.navigateByUrl(url);
  TestBed.tick();
  return { harness, http: TestBed.inject(HttpTestingController), auth };
}

export async function settle(harness: RouterTestingHarness) {
  await harness.fixture.whenStable();
  harness.detectChanges();
  return harness.routeNativeElement as HTMLElement;
}

export const q = (el: HTMLElement, id: string) => el.querySelector(`[data-testid="${id}"]`);
export const all = (el: HTMLElement, selector: string) => [...el.querySelectorAll(selector)];
export const rows = (el: HTMLElement, id: string) => all(el, `[data-testid="${id}"] tbody tr`);
