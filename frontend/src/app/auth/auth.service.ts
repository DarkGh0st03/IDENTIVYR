import { Injectable, InjectionToken, computed, inject, signal } from '@angular/core';
import { User, UserManager } from 'oidc-client-ts';
import { adminOidcSettings } from './auth-settings';
import { safeReturnPath } from './return-path';

/** Factory for the OIDC user manager; replaced in tests. */
export const USER_MANAGER = new InjectionToken<UserManager>('USER_MANAGER', {
  providedIn: 'root',
  factory: () => new UserManager(adminOidcSettings(window.location.origin)),
});

/** Browser location operations used by the callback handling; replaced in tests. */
export const BROWSER_LOCATION = new InjectionToken<Pick<Location, 'search' | 'pathname'> & { replace(url: string): void }>(
  'BROWSER_LOCATION',
  {
    providedIn: 'root',
    factory: () => ({
      get search() {
        return window.location.search;
      },
      get pathname() {
        return window.location.pathname;
      },
      replace: (url: string) => window.history.replaceState(null, '', url),
    }),
  },
);

/**
 * Administrative sign-in state of the console.
 *
 * Holds the signed-in user in memory and exposes the access token to the HTTP interceptor only.
 * Whether the user may do anything is decided by the core API, never here.
 */
@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly manager = inject(USER_MANAGER);
  private readonly location = inject(BROWSER_LOCATION);
  private readonly current = signal<User | null>(null);
  private readonly failure = signal<string | null>(null);

  /** Signed in with a token that has not expired. */
  readonly signedIn = computed(() => {
    const user = this.current();
    return user !== null && !user.expired;
  });

  /** Display name from the ID token, for the header only. */
  readonly displayName = computed(() => this.current()?.profile.preferred_username ?? null);

  /** A sign-in error to show, if the last redirect failed. */
  readonly error = this.failure.asReadonly();

  constructor() {
    this.manager.events.addUserLoaded((user) => this.current.set(user));
    this.manager.events.addUserUnloaded(() => this.current.set(null));
    this.manager.events.addSilentRenewError(() => this.current.set(null));
    this.manager.events.addAccessTokenExpired(() => this.current.set(null));
  }

  /** Completes a pending redirect sign-in, if the URL carries one. Called once at start-up. */
  async init(): Promise<void> {
    // Interaction state (state, nonce, PKCE verifier) of a redirect that was abandoned, for example by going
    // back from the identity provider, stays in sessionStorage until it is cleared; drop the stale entries.
    this.manager.clearStaleState().catch(() => undefined);
    const params = new URLSearchParams(this.location.search);
    if (!params.has('state') || !(params.has('code') || params.has('error'))) {
      return;
    }
    let target = this.location.pathname;
    try {
      const user = await this.manager.signinRedirectCallback();
      this.current.set(user);
      target = returnPathOf(user.state) ?? target;
    } catch {
      this.failure.set('Sign-in did not complete. Try again.');
    } finally {
      // Remove the code and state from the address bar and history; go back where sign-in started.
      this.location.replace(target);
    }
  }

  /** Redirects to the identity provider; returnPath is where the console reopens afterwards. */
  async signIn(returnPath?: string): Promise<void> {
    this.failure.set(null);
    const path = safeReturnPath(returnPath);
    await this.manager.signinRedirect(path ? { state: { returnPath: path } } : undefined);
  }

  /** Signs in anew although a session exists, for an operation that needs a recent sign-in (RFC 9470). */
  async signInAfresh(returnPath?: string): Promise<void> {
    this.failure.set(null);
    const path = safeReturnPath(returnPath);
    await this.manager.signinRedirect({ prompt: 'login', ...(path ? { state: { returnPath: path } } : {}) });
  }

  async signOut(): Promise<void> {
    const user = this.current();
    this.current.set(null);
    await this.manager.signoutRedirect({ id_token_hint: user?.id_token });
  }

  /** The current access token, or null when signed out or expired. */
  accessToken(): string | null {
    const user = this.current();
    return user && !user.expired ? user.access_token : null;
  }
}

function returnPathOf(state: unknown): string | null {
  if (typeof state !== 'object' || state === null || !('returnPath' in state)) {
    return null;
  }
  return safeReturnPath((state as { returnPath: unknown }).returnPath);
}
