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

/** A character that reverses the text after it, and shows nothing itself. */
const OVERRIDE = '\u202E';

/** What the core itself writes: times, identifiers it makes, digests and names of its own states. No source can choose them. */
const WRITTEN_BY_THE_CORE = new Set([
  ...['evaluatedAt', 'openedAt', 'recordedAt', 'since', 'countsFrom', 'observationStartedAt', 'occurredAt', 'proposedAt', 'reportedAt'],
  ...['reviewAskedAt', 'reviewFinishedAt', 'run', 'runId', 'observation', 'observationId', 'observationRun', 'ledgerEventId', 'id'],
  ...['answerDigest', 'condition', 'configurationDigest', 'digest', 'question', 'semantic', 'content', 'context'],
  ...['age', 'applicability', 'authorityState', 'change', 'conclusion', 'currency', 'freshness', 'kind', 'latestResult', 'layer', 'outcome'],
  ...['problem', 'rule', 'severity', 'standing', 'state', 'accessRemoved', 'bindingAbsent', 'notRecreated'],
]);

/**
 * Every variant of a document in which one string that a source or a person can choose carries the override, with the
 * place of that string. Of the elements of a list, the first that has the field is enough.
 */
export function overridden<T>(document: T): [string, T][] {
  const places: (string | number)[][] = [];
  const seen = new Set<string>();
  const walk = (value: unknown, path: (string | number)[]): void => {
    const field = path[path.length - 1];
    if (typeof value === 'string') {
      const place = path.map((p) => (typeof p === 'number' ? '*' : p)).join('.');
      if (!WRITTEN_BY_THE_CORE.has(`${field}`) && path[path.length - 2] !== 'epochs' && !seen.has(place)) {
        seen.add(place);
        places.push(path);
      }
    }
    else if (Array.isArray(value)) value.forEach((v, i) => walk(v, [...path, i]));
    else if (value && typeof value === 'object') Object.entries(value).forEach(([k, v]) => walk(v, [...path, k]));
  };
  walk(document, []);
  return places.map((path) => {
    const copy = structuredClone(document);
    const owner = path.slice(0, -1).reduce<never>((o, k) => o[k as never], copy as never) as Record<string, string>;
    const key = path[path.length - 1];
    owner[key] = `a${OVERRIDE}${owner[key]}`;
    return [path.join('.'), copy];
  });
}

/** Whether the page carries the override as it is, in its text or in what a screen reader or a tooltip says. */
export function carriesOverride(el: HTMLElement): boolean {
  const said = [...el.querySelectorAll('[aria-label], [title]')].map((e) => `${e.getAttribute('aria-label')}${e.getAttribute('title')}`);
  return [el.textContent ?? '', ...said].some((t) => t.includes(OVERRIDE));
}
