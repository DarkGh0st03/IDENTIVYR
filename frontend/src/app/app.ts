import { HttpErrorResponse, httpResource } from '@angular/common/http';
import { ChangeDetectionStrategy, Component, computed, inject } from '@angular/core';
import { AuthService } from './auth/auth.service';

/** The caller's administrative session, as verified and returned by the core API. */
export interface AdminSession {
  subject: string;
  username: string | null;
  roles: string[];
  authenticationLevel: string;
  authenticatedAt: string | null;
  expiresAt: string;
}

export const ADMIN_SESSION_URL = '/api/v1/admin/session';

/**
 * Application shell (M0.2): administrative sign-in and the session endpoint of the core API.
 *
 * The console shows what the server returns. It makes no authorization decision: a user without
 * the admin role sees the server's refusal.
 */
@Component({
  selector: 'idv-root',
  templateUrl: './app.html',
  styleUrl: './app.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class App {
  protected readonly productName = 'IDENTIVYR';
  protected readonly tagline = 'Unified Human & Non-Human Identity Security Platform';
  protected readonly buildStage = 'M0.2 administrative plane';

  protected readonly auth = inject(AuthService);

  protected readonly session = httpResource<AdminSession>(() =>
    this.auth.signedIn() ? ADMIN_SESSION_URL : undefined,
  );

  protected readonly sessionError = computed(() => {
    const error = this.session.error();
    if (!error) {
      return null;
    }
    const status = error instanceof HttpErrorResponse ? error.status : 0;
    if (status === 401) {
      return 'The core API rejected the access token (401).';
    }
    if (status === 403) {
      return 'Signed in, but this account is not an IDENTIVYR administrator (403).';
    }
    return 'The core API is not reachable.';
  });

  protected signIn(): Promise<void> {
    return this.auth.signIn();
  }

  protected signOut(): Promise<void> {
    return this.auth.signOut();
  }
}
