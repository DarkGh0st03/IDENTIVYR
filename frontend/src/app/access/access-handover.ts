import { Injectable, computed, effect, inject, signal } from '@angular/core';
import { NavigationCancel, NavigationEnd, NavigationError, Router } from '@angular/router';
import { ApiAccess } from '../auth/api-access';
import { AuthService } from '../auth/auth.service';
import { IdentityQuestion } from './lists-prepare';

/** A question about an identity that another page of the console brings to Access. */
export interface Handover {
  ask: 'reach' | 'steps';
  question: IdentityQuestion;
}

/**
 * Carries one identity from the page that shows it to the form of the Access page. It is only here, in memory: not in the address, nor in
 * the state of the navigation, which the browser keeps in its history. It is forgotten when it is read, when the session ends or is
 * refused, and when the administrator lands anywhere else.
 */
@Injectable({ providedIn: 'root' })
export class AccessHandover {
  private readonly router = inject(Router);
  private readonly auth = inject(AuthService);
  private readonly access = inject(ApiAccess);
  private readonly held = signal<Handover | null>(null);
  /** The session that brought it no longer holds. */
  readonly over = computed(() => !this.auth.signedIn() || this.access.refusal() !== null);

  constructor() {
    effect(() => {
      if (this.over()) {
        this.held.set(null);
      }
    });
    this.router.events.subscribe((event) => {
      const elsewhere = event instanceof NavigationEnd && event.urlAfterRedirects.split(/[?#]/)[0] !== '/access';
      if (elsewhere || event instanceof NavigationCancel || event instanceof NavigationError) {
        this.held.set(null);
      }
    });
  }

  /** Opens the Access page with the question in its form. Nothing is sent. */
  bring(handover: Handover): void {
    this.held.set(handover);
    void this.router.navigateByUrl('/access');
  }

  take(): Handover | null {
    const handover = this.over() ? null : this.held();
    this.held.set(null);
    return handover;
  }
}
