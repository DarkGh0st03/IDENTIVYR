import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Injectable, computed, effect, inject, signal } from '@angular/core';
import { catchError, map, of } from 'rxjs';
import { AuthService } from './auth.service';

const SESSION_URL = '/api/v1/admin/session';
const READS = ['platform-viewer', 'platform-operator', 'platform-admin'];
const AUDITS = ['platform-auditor', 'platform-admin'];
const ACTS = ['platform-operator', 'platform-admin'];

/**
 * The roles that the core reports for this session (ADR-062), to leave out of the menu what it would refuse. They decide
 * nothing: until they are known, and if they cannot be, everything is offered and the core answers. They are asked for once
 * for each sign-in: a role given or taken away meanwhile shows at the next one, or in the core's answers.
 */
@Injectable({ providedIn: 'root' })
export class SessionRoles {
  private readonly auth = inject(AuthService);
  private readonly http = inject(HttpClient);
  private readonly known = signal<readonly string[] | null>(null);
  private asked: Promise<void> | null = null;

  readonly reads = computed(() => this.has(READS));
  readonly audits = computed(() => this.has(AUDITS));
  /** The core knows no role of this account, and refuses it every page. */
  readonly none = computed(() => this.known()?.length === 0);
  /** Why this account cannot ask for a change; null if it can, or if that is not known. */
  readonly whyNotAct = computed(() => {
    const roles = this.known();
    if (roles === null) return null;
    if (!this.has(ACTS)) return 'Your account reads and does not propose: that needs the role platform-operator.';
    return roles.includes('platform-auditor')
      ? 'Your account has the role platform-auditor too, and who reads the ledger of what is done does not act: one of the two roles has to go.'
      : null;
  });

  constructor() {
    effect(() => {
      if (!this.auth.signedIn()) {
        this.known.set(null);
        this.asked = null;
      }
    });
  }

  /** The first page of this account. */
  async home(): Promise<string> {
    if (this.auth.signedIn()) await this.load();
    return this.reads() || !this.audits() ? '/overview' : '/audit';
  }

  load(): Promise<void> {
    this.asked ??= new Promise((resolve) => {
      this.http
        .get<unknown>(SESSION_URL)
        .pipe(
          map(rolesOf),
          // Refused: the core knows no role of this account. Anything else says nothing about its roles.
          catchError((error: unknown) => of(error instanceof HttpErrorResponse && error.status === 403 ? [] : null)),
        )
        .subscribe((roles) => {
          if (this.auth.signedIn()) this.known.set(roles);
          resolve();
        });
    });
    return this.asked;
  }

  private has(some: readonly string[]): boolean {
    const roles = this.known();
    return roles === null || roles.some((r) => some.includes(r));
  }
}

function rolesOf(session: unknown): string[] | null {
  const roles = (session as { roles?: unknown } | null)?.roles;
  return Array.isArray(roles) && roles.every((r) => typeof r === 'string') ? roles : null;
}
