import { InMemoryWebStorage, WebStorageStateStore } from 'oidc-client-ts';
import { ADMIN_CLIENT_ID, adminOidcSettings, isSafeIssuer } from './auth-settings';

describe('adminOidcSettings', () => {
  const settings = adminOidcSettings('http://localhost:4200', 'https://sso.example.org/realms/idv');

  it('uses the Authorization Code flow with PKCE against the admin realm', () => {
    expect(settings.authority).toBe('https://sso.example.org/realms/idv');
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

describe('isSafeIssuer', () => {
  it.each(['https://sso.example.org/realms/identivyr-admin', 'https://localhost:8180/realms/x', 'http://localhost:8180/realms/x', 'http://127.0.0.1:8180/realms/x', 'http://[::1]:8180/realms/x'])(
    'takes %s', (issuer) => expect(isSafeIssuer(issuer)).toBe(true),
  );

  it.each([
    'http://sso.example.org/realms/x', 'http://localhost.example.org/realms/x', 'http://127.0.0.1.example.org/', 'http://localhost@example.org/', 'https://user:secret@sso.example.org/',
    'https://sso.example.org/?to=x', 'https://sso.example.org/#x', 'https://sso.example.org/?', ' https://sso.example.org/', 'https:\\\\sso.example.org', 'javascript:alert(1)', 'data:text/html,x', '//sso.example.org/', '/realms/x', '', null, undefined, 7,
    ['https://sso.example.org/'],
  ])('refuses %s', (issuer) => expect(isSafeIssuer(issuer)).toBe(false));
});
