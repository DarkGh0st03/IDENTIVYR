import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { User } from 'oidc-client-ts';
import { SIGN_IN_URL } from './auth-settings';
import { authInterceptor } from './auth.interceptor';
import { AuthService, BROWSER_LOCATION, USER_MANAGER } from './auth.service';

function fakeManager() {
  return {
    events: {
      addUserLoaded: vi.fn(),
      addUserUnloaded: vi.fn(),
      addSilentRenewError: vi.fn(),
      addAccessTokenExpired: vi.fn(),
    },
    signinRedirectCallback: vi.fn(),
    signinRedirect: vi.fn().mockResolvedValue(undefined),
    signoutRedirect: vi.fn().mockResolvedValue(undefined),
    clearStaleState: vi.fn().mockResolvedValue(undefined),
  };
}

const ISSUER = 'https://sso.example.org/realms/idv';

/** The service with its core, which answers nothing by itself. */
function bare(search: string) {
  const manager = fakeManager();
  const make = vi.fn().mockReturnValue(manager);
  const location = { search, pathname: '/', replace: vi.fn() };
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(withInterceptors([authInterceptor])),
      provideHttpClientTesting(),
      { provide: USER_MANAGER, useValue: make },
      { provide: BROWSER_LOCATION, useValue: location },
    ],
  });
  return { service: TestBed.inject(AuthService), manager, make, location, http: TestBed.inject(HttpTestingController) };
}

/** The same with a core that says where to sign in. */
function setup(search: string) {
  const all = bare(search);
  const { http } = all;
  const said = <A extends unknown[]>(act: (...args: A) => Promise<void>) => (...args: A) => {
    const done = act(...args);
    http.match(SIGN_IN_URL).forEach((r) => r.flush({ issuer: ISSUER }));
    return done;
  };
  const { service } = all;
  return { ...all, service: Object.assign(Object.create(service) as AuthService, { init: said(() => service.init()), signIn: said((p?: string) => service.signIn(p)), signInAfresh: said((p?: string) => service.signInAfresh(p)) }) };
}

const user = (expired: boolean) =>
  ({ access_token: 'at', id_token: 'it', expired, profile: { preferred_username: 'idv-admin' } }) as unknown as User;

describe('AuthService', () => {
  it('does nothing at start-up without a pending callback, except dropping stale redirect state', async () => {
    const { service, manager, location } = setup('');
    await service.init();

    expect(manager.clearStaleState).toHaveBeenCalledTimes(1);

    expect(manager.signinRedirectCallback).not.toHaveBeenCalled();
    expect(location.replace).not.toHaveBeenCalled();
    expect(service.signedIn()).toBe(false);
    expect(service.accessToken()).toBeNull();
  });

  it('completes the redirect callback and removes code and state from the URL', async () => {
    const { service, manager, location } = setup('?code=c&state=s&iss=x');
    manager.signinRedirectCallback.mockResolvedValue(user(false));
    await service.init();

    expect(service.signedIn()).toBe(true);
    expect(service.accessToken()).toBe('at');
    expect(service.displayName()).toBe('idv-admin');
    expect(location.replace).toHaveBeenCalledWith('/');
  });

  it('asks for a new authentication when an operation needs a recent one, and comes back to the same page', async () => {
    const { service, manager } = setup('');
    await service.signInAfresh('/findings/detail?id=x');
    expect(manager.signinRedirect).toHaveBeenCalledWith({ prompt: 'login', state: { returnPath: '/findings/detail?id=x' } });
    await service.signInAfresh('https://example.org/');
    expect(manager.signinRedirect).toHaveBeenLastCalledWith({ prompt: 'login' });
  });

  it('reports a failed callback without signing in', async () => {
    const { service, manager, location } = setup('?error=access_denied&state=s');
    manager.signinRedirectCallback.mockRejectedValue(new Error('denied'));
    await service.init();

    expect(service.signedIn()).toBe(false);
    expect(service.error()).toContain('did not complete');
    expect(location.replace).toHaveBeenCalledWith('/');
  });

  it('never exposes an expired access token', async () => {
    const { service, manager } = setup('?code=c&state=s');
    manager.signinRedirectCallback.mockResolvedValue(user(true));
    await service.init();

    expect(service.signedIn()).toBe(false);
    expect(service.accessToken()).toBeNull();
  });

  it.each(['addAccessTokenExpired', 'addSilentRenewError', 'addUserUnloaded'] as const)('forgets the session when the identity library says %s', async (event) => {
    const { service, manager } = setup('?code=c&state=s');
    manager.signinRedirectCallback.mockResolvedValue(user(false));
    await service.init();
    expect(service.signedIn()).toBe(true);
    (manager.events[event].mock.calls[0][0] as () => void)();
    expect(service.signedIn()).toBe(false);
  });

  it('signs out through the identity provider with the ID token hint', async () => {
    const { service, manager } = setup('?code=c&state=s');
    manager.signinRedirectCallback.mockResolvedValue(user(false));
    await service.init();
    await service.signOut();

    expect(service.signedIn()).toBe(false);
    expect(manager.signoutRedirect).toHaveBeenCalledWith({ id_token_hint: 'it' });
  });

  it('keeps a valid return path in the local sign-in state and returns there', async () => {
    const { service, manager, location } = setup('?code=c&state=s');
    await service.signIn('/identities?q=E-1');
    expect(manager.signinRedirect).toHaveBeenCalledWith({ state: { returnPath: '/identities?q=E-1' } });

    manager.signinRedirectCallback.mockResolvedValue({ ...user(false), state: { returnPath: '/identities?q=E-1' } });
    await service.init();
    expect(location.replace).toHaveBeenCalledWith('/identities?q=E-1');
  });

  it('ignores an unsafe return path', async () => {
    const { service, manager, location } = setup('?code=c&state=s');
    await service.signIn('https://evil.example/');
    expect(manager.signinRedirect).toHaveBeenCalledWith(undefined);

    manager.signinRedirectCallback.mockResolvedValue({ ...user(false), state: { returnPath: '//evil.example' } });
    await service.init();
    expect(location.replace).toHaveBeenCalledWith('/');
  });

  describe('asks the core where to sign in', () => {
    it('without a token, once, and makes the manager for that issuer', async () => {
      const { service, make, manager, http } = bare('');
      void service.init();
      const first = service.signIn('/sources');
      const second = service.signIn('/sources');
      const request = http.expectOne({ url: SIGN_IN_URL, method: 'GET' });
      expect(request.request.headers.has('Authorization')).toBe(false);
      expect(manager.signinRedirect).not.toHaveBeenCalled();
      request.flush({ issuer: ISSUER });
      await Promise.all([first, second]);
      expect(make).toHaveBeenCalledExactlyOnceWith(ISSUER);
      expect(manager.signinRedirect).toHaveBeenCalledTimes(2);
      await service.signIn();
      http.verify();
    });

    it('and opens the page without waiting for it', async () => {
      const { service, http } = bare('');
      await service.init();
      http.expectOne(SIGN_IN_URL);
      expect(service.error()).toBeNull();
    });

    it('and before it completes a sign-in', async () => {
      const { service, manager, http } = bare('?code=c&state=s');
      manager.signinRedirectCallback.mockResolvedValue(user(false));
      const done = service.init();
      expect(manager.signinRedirectCallback).not.toHaveBeenCalled();
      http.expectOne(SIGN_IN_URL).flush({ issuer: ISSUER });
      await done;
      expect(service.signedIn()).toBe(true);
    });

    it.each([
      ['http://sso.example.org/realms/idv', 'not encrypted'], ['', 'not encrypted'], [undefined, 'did not say where'], [null, 'did not say where'], [{ url: ISSUER }, 'did not say where'],
    ])('and sends nobody to %s', async (issuer, why) => {
      const { service, make, manager, http } = bare('');
      const done = service.signIn();
      http.expectOne(SIGN_IN_URL).flush({ issuer });
      await done;
      expect(service.error()).toContain('Sign-in is not possible');
      expect(service.error()).toContain(why);
      expect(service.error()).not.toContain('example.org');
      expect(make).not.toHaveBeenCalled();
      expect(manager.signinRedirect).not.toHaveBeenCalled();
    });

    it('and says why it cannot, then asks again when it is told to', async () => {
      const { service, manager, http } = bare('');
      const failed = service.signIn();
      http.expectOne(SIGN_IN_URL).flush(null, { status: 502, statusText: 'x' });
      await failed;
      expect(service.error()).toContain('the core did not say where to sign in. It may not be running');
      const again = service.signIn();
      expect(service.error()).toBeNull();
      http.expectOne(SIGN_IN_URL).flush({ issuer: ISSUER });
      await again;
      expect(manager.signinRedirect).toHaveBeenCalledTimes(1);
      expect(service.error()).toBeNull();
    });

    it('takes a page of another program for no answer', async () => {
      const { service, http } = bare('');
      const done = service.signIn();
      http.expectOne(SIGN_IN_URL).flush('<!doctype html>');
      await done;
      expect(service.error()).toContain('did not say where to sign in');
    });

    it.each([['7', 'at least 7 seconds'], ['1', 'at least 1 second,'], [null, 'a moment']])('says how long to wait after too many requests (%s)', async (wait, words) => {
      const { service, http } = bare('');
      const done = service.signIn();
      http.expectOne(SIGN_IN_URL).flush({ error: 'request-limit' }, { status: 429, statusText: 'x', headers: wait === null ? {} : { 'Retry-After': wait } });
      await done;
      expect(service.error()).toContain('too many requests');
      expect(service.error()).toContain(words);
    });

    it('gives up on a core that never answers', async () => {
      vi.useFakeTimers();
      try {
        const { service, http } = bare('');
        const done = service.signIn();
        http.expectOne(SIGN_IN_URL);
        await vi.advanceTimersByTimeAsync(10_001);
        await done;
        expect(service.error()).toContain('did not say where to sign in');
      } finally {
        vi.useRealTimers();
      }
    });

    it('takes the code out of the address also when it could not be used', async () => {
      const { service, manager, location, http } = bare('?code=c&state=s');
      const done = service.init();
      http.expectOne(SIGN_IN_URL).flush(null, { status: 503, statusText: 'x' });
      await done;
      expect(location.replace).toHaveBeenCalledWith('/');
      expect(manager.signinRedirectCallback).not.toHaveBeenCalled();
      expect(service.error()).toContain('Sign-in is not possible');
    });
  });

  it('says that the sign-in service did not answer, instead of nothing', async () => {
    const { service, manager } = setup('');
    manager.signinRedirect.mockRejectedValue(new Error('Failed to fetch'));
    await service.signIn();
    expect(service.error()).toContain('The sign-in service did not answer, or this browser does not trust its certificate.');
  });
});
