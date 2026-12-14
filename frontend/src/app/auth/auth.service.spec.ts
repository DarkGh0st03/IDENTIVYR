import { TestBed } from '@angular/core/testing';
import { User } from 'oidc-client-ts';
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
  };
}

function setup(search: string) {
  const manager = fakeManager();
  const location = { search, pathname: '/', replace: vi.fn() };
  TestBed.configureTestingModule({
    providers: [
      { provide: USER_MANAGER, useValue: manager },
      { provide: BROWSER_LOCATION, useValue: location },
    ],
  });
  return { service: TestBed.inject(AuthService), manager, location };
}

const user = (expired: boolean) =>
  ({ access_token: 'at', id_token: 'it', expired, profile: { preferred_username: 'idv-admin' } }) as unknown as User;

describe('AuthService', () => {
  it('does nothing at start-up without a pending callback', async () => {
    const { service, manager, location } = setup('');
    await service.init();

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

  it('signs out through the identity provider with the ID token hint', async () => {
    const { service, manager } = setup('?code=c&state=s');
    manager.signinRedirectCallback.mockResolvedValue(user(false));
    await service.init();
    await service.signOut();

    expect(service.signedIn()).toBe(false);
    expect(manager.signoutRedirect).toHaveBeenCalledWith({ id_token_hint: 'it' });
  });
});
