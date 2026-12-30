import { ChangeDetectionStrategy, Component } from '@angular/core';
import { pageResource } from './auth/api-access';
import { ApiError } from './identity/identity-ui';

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

/** The session endpoint of M0.2: what the core API verified about the caller. */
@Component({
  selector: 'idv-session-page',
  imports: [ApiError],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 id="session-heading" #heading tabindex="-1">Administrative session</h2>
    @if (page.error(); as error) {
      <idv-api-error [error]="error" (retry)="heading.focus(); page.retry()" />
    } @else if (session.hasValue()) {
      <dl class="facts" data-testid="admin-session">
        <dt>User</dt>
        <dd data-testid="session-username">{{ session.value().username }}</dd>
        <dt>Subject</dt>
        <dd>{{ session.value().subject }}</dd>
        <dt>Roles</dt>
        <dd data-testid="session-roles">{{ session.value().roles.join(', ') }}</dd>
        <dt>Authentication level</dt>
        <dd data-testid="session-acr">{{ session.value().authenticationLevel }}</dd>
        <dt>Token expires</dt>
        <dd>{{ session.value().expiresAt }}</dd>
      </dl>
    } @else {
      <p data-testid="loading">Loading the session from the core API…</p>
    }
  `,
})
export class SessionPage {
  protected readonly page = pageResource<AdminSession>(() => ADMIN_SESSION_URL);
  protected readonly session = this.page.resource;
}
