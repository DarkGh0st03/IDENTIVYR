import { InMemoryWebStorage, UserManagerSettings, WebStorageStateStore } from 'oidc-client-ts';

/**
 * OIDC settings of the admin console (ADR-034).
 *
 * - The issuer is what the core says it is (GET /api/v1/sign-in): the one it accepts tokens from, and the one its content
 *   security policy lets this page reach. The console holds no address of its own.
 * - Authorization Code flow with PKCE (S256). The client is public: it holds no secret.
 * - acr_values=mfa requests the MFA level; the realm also enforces it, and the core API verifies
 *   the resulting acr claim server-side. The console's own checks are for display only.
 * - Tokens live in memory only (InMemoryWebStorage): never in localStorage or sessionStorage.
 *   A reload drops them; the next sign-in requires a fresh TOTP code (the realm grants no level-2
 *   reuse).
 * - Only the short-lived interaction state of an ongoing redirect (state, nonce, PKCE verifier)
 *   is kept in sessionStorage, because it must survive the redirect to Keycloak and back. The
 *   library removes it when the callback is processed; the state of an abandoned redirect is removed
 *   at start-up once it is stale (staleStateAgeInSeconds, 15 minutes by default).
 * - No session-monitor iframe and no userinfo call: the console needs neither.
 */
export const SIGN_IN_URL = '/api/v1/sign-in';
export const ADMIN_CLIENT_ID = 'identivyr-admin-web';
export const REQUIRED_ACR = 'mfa';

const THIS_COMPUTER = ['localhost', '127.0.0.1', '[::1]'];

/**
 * Whether the administrator may be sent to this address to sign in: over TLS, or without it on this computer only. Otherwise the password
 * and the one-time code would cross a network in the clear.
 */
export function isSafeIssuer(value: unknown): value is string {
  if (typeof value !== 'string' || value !== value.trim() || !URL.canParse(value)) {
    return false;
  }
  const { protocol, hostname, username, password, search, hash } = new URL(value);
  const plain = username === '' && password === '' && search === '' && hash === '' && !/[?#\\]/.test(value);
  return plain && (protocol === 'https:' || (protocol === 'http:' && THIS_COMPUTER.includes(hostname)));
}

export function adminOidcSettings(origin: string, issuer: string): UserManagerSettings {
  const redirectUri = `${origin}/`;
  return {
    authority: issuer,
    client_id: ADMIN_CLIENT_ID,
    redirect_uri: redirectUri,
    post_logout_redirect_uri: redirectUri,
    response_type: 'code',
    response_mode: 'query',
    scope: 'openid',
    acr_values: REQUIRED_ACR,
    disablePKCE: false,
    loadUserInfo: false,
    monitorSession: false,
    automaticSilentRenew: true,
    includeIdTokenInSilentRenew: false,
    revokeTokensOnSignout: true,
    revokeTokenTypes: ['refresh_token'],
    filterProtocolClaims: true,
    userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
    stateStore: new WebStorageStateStore({ store: sessionStorage }),
  };
}
