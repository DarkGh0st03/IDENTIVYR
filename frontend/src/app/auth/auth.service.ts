import { HttpClient } from '@angular/common/http';
import { Injectable, InjectionToken, computed, inject, signal } from '@angular/core';
import { firstValueFrom, timeout } from 'rxjs';
import { SigninRedirectArgs, User, UserManager } from 'oidc-client-ts';
import { classifyError, retryAfterSeconds } from '../identity/identity-api';
import { SIGN_IN_URL, adminOidcSettings, isSafeIssuer } from './auth-settings';
import { safeReturnPath } from './return-path';

/** Makes the OIDC user manager for an issuer; replaced in tests. */
export const USER_MANAGER = new InjectionToken<(issuer: string) => UserManager>('USER_MANAGER', {
  providedIn: 'root',
  factory: () => (issuer) => new UserManager(adminOidcSettings(window.location.origin, issuer)),
});

/** How long the core may take to say where to sign in. */
const ISSUER_TIMEOUT_MS = 10_000;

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
  private readonly make = inject(USER_MANAGER);
  private readonly http = inject(HttpClient);
  /** Absent until the core has said where to sign in. While it is being asked, everybody waits for the same answer. */
  private manager: Promise<UserManager | null> | null = null;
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

  /** The manager for the issuer of this core, or null after saying why there is none. The next call then asks again. */
  private connect(): Promise<UserManager | null> {
    this.manager ??= this.askCore().then((manager) => {
      if (manager === null) {
        this.manager = null;
      }
      return manager;
    });
    return this.manager;
  }

  private async askCore(): Promise<UserManager | null> {
    let answer: { issuer?: unknown } | null;
    try {
      answer = await firstValueFrom(this.http.get<{ issuer?: unknown } | null>(SIGN_IN_URL).pipe(timeout(ISSUER_TIMEOUT_MS)));
    } catch (error) {
      this.failure.set(notAnswered(error));
      return null;
    }
    const issuer = answer?.issuer;
    if (!isSafeIssuer(issuer)) {
      this.failure.set(
        typeof issuer === 'string'
          ? 'Sign-in is not possible: the core names an address for the sign-in that is not encrypted, or is not an address. The password would not be safe there. Correct the issuer in the configuration of the core, then try again.'
          : 'Sign-in is not possible: the core did not say where to sign in. Its version may not fit this console.',
      );
      return null;
    }
    const manager = this.make(issuer);
    manager.events.addUserLoaded((user) => this.current.set(user));
    manager.events.addUserUnloaded(() => this.current.set(null));
    manager.events.addSilentRenewError(() => this.current.set(null));
    manager.events.addAccessTokenExpired(() => this.current.set(null));
    // Interaction state (state, nonce, PKCE verifier) of a redirect that was abandoned, for example by going
    // back from the identity provider, stays in sessionStorage until it is cleared; drop the stale entries.
    manager.clearStaleState().catch(() => undefined);
    return manager;
  }

  /**
   * Asks the core where to sign in, and completes a pending redirect sign-in, if the URL carries one. Called once at start-up. The page
   * waits for the core only in that case; a core that does not answer never keeps it from opening.
   */
  async init(): Promise<void> {
    const connected = this.connect();
    const params = new URLSearchParams(this.location.search);
    if (!params.has('state') || !(params.has('code') || params.has('error'))) {
      return;
    }
    let target = this.location.pathname;
    try {
      const manager = await connected;
      if (manager === null) {
        return; // why is said already; the code is of no use later, so it leaves the address below
      }
      const user = await manager.signinRedirectCallback();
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
  signIn(returnPath?: string): Promise<void> {
    const path = safeReturnPath(returnPath);
    return this.redirect(path ? { state: { returnPath: path } } : undefined);
  }

  private async redirect(how: SigninRedirectArgs | undefined): Promise<void> {
    this.failure.set(null);
    const manager = await this.connect();
    try {
      await manager?.signinRedirect(how);
    } catch {
      this.failure.set('The sign-in service did not answer, or this browser does not trust its certificate. Try again.');
    }
  }

  /** Signs in anew although a session exists, for an operation that needs a recent sign-in (RFC 9470). */
  signInAfresh(returnPath?: string): Promise<void> {
    const path = safeReturnPath(returnPath);
    return this.redirect({ prompt: 'login', ...(path ? { state: { returnPath: path } } : {}) });
  }

  async signOut(): Promise<void> {
    const user = this.current();
    this.current.set(null);
    await (await this.connect())?.signoutRedirect({ id_token_hint: user?.id_token });
  }

  /** The current access token, or null when signed out or expired. */
  accessToken(): string | null {
    const user = this.current();
    return user && !user.expired ? user.access_token : null;
  }
}

function notAnswered(error: unknown): string {
  const wait = retryAfterSeconds(error);
  return classifyError(error) === 'too-many-requests'
    ? `Sign-in is not possible yet: the core receives too many requests. Wait${wait === null ? ' a moment' : ` at least ${wait} ${wait === 1 ? 'second' : 'seconds'}`}, then try again.`
    : 'Sign-in is not possible: the core did not say where to sign in. It may not be running, or its version may not fit this console. Try again.';
}

function returnPathOf(state: unknown): string | null {
  if (typeof state !== 'object' || state === null || !('returnPath' in state)) {
    return null;
  }
  return safeReturnPath((state as { returnPath: unknown }).returnPath);
}
