import { InMemoryWebStorage, WebStorageStateStore } from 'oidc-client-ts';
import { ADMIN_CLIENT_ID, ADMIN_REALM, adminOidcSettings } from './auth-settings';

describe('adminOidcSettings', () => {
  const settings = adminOidcSettings('http://localhost:4200');

  it('uses the Authorization Code flow with PKCE against the admin realm', () => {
    expect(settings.authority).toBe(ADMIN_REALM);
    expect(settings.client_id).toBe(ADMIN_CLIENT_ID);
    expect(settings.response_type).toBe('code');
    expect(settings.disablePKCE).toBe(false);
    expect(settings).not.toHaveProperty('client_secret');
  });

  it('requests the MFA authentication level', () => {
    expect(settings.acr_values).toBe('mfa');
  });

  it('redirects back to the console origin only', () => {
    expect(settings.redirect_uri).toBe('http://localhost:4200/');
    expect(settings.post_logout_redirect_uri).toBe('http://localhost:4200/');
  });

  it('keeps tokens in memory only and revokes the refresh token on sign-out', () => {
    const userStore = settings.userStore as WebStorageStateStore;
    expect(userStore).toBeInstanceOf(WebStorageStateStore);
    expect((userStore as unknown as { _store: Storage })._store).toBeInstanceOf(InMemoryWebStorage);
    expect(settings.revokeTokensOnSignout).toBe(true);
    expect(settings.revokeTokenTypes).toEqual(['refresh_token']);
  });

  it('keeps only the redirect interaction state in sessionStorage, never in localStorage', () => {
    const stateStore = settings.stateStore as WebStorageStateStore;
    expect((stateStore as unknown as { _store: Storage })._store).toBe(sessionStorage);
  });
});
