import { HttpErrorResponse, HttpResourceRequest, httpResource } from '@angular/common/http';
import { Injectable, computed, effect, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { NavigationEnd, Router } from '@angular/router';
import { AuthService } from './auth.service';

/**
 * The latest refusal of the API for this session: a 401 (the session is no longer accepted) or a 403 (the
 * administrator's role no longer allows it), whichever request it answered. Data loaded before such a refusal
 * must not stay on screen as if it were still accessible (M1.5 review, item C.3): the shared listing drops it
 * and shows the refusal instead, until the administrator asks again or signs in again. The pages' own resources
 * do the same through pageResource().
 *
 * A 403 may also be about one page only, since each role has its own (ADR-062): opening another page asks again. What was
 * loaded before stays dropped, and if the role is gone that page is refused too. A 401 is about the session and stands.
 */
@Injectable({ providedIn: 'root' })
export class ApiAccess {
  private readonly latest = signal<HttpErrorResponse | null>(null);
  readonly refusal = this.latest.asReadonly();

  constructor() {
    const router = inject(Router);
    // At the end, when the refused page is gone: before, it would ask again itself.
    let shown = path(router.url);
    router.events.pipe(takeUntilDestroyed()).subscribe((event) => {
      if (!(event instanceof NavigationEnd)) return;
      const before = shown;
      shown = path(event.urlAfterRedirects);
      if (shown !== before && this.latest()?.status === 403) this.latest.set(null);
    });
    // A refusal belongs to the session that received it: signing out (or token expiry) clears it, whether or
    // not the shared listing was ever opened.
    const auth = inject(AuthService);
    effect(() => {
      if (!auth.signedIn()) {
        this.latest.set(null);
      }
    });
  }

  report(error: HttpErrorResponse): void {
    this.latest.set(error);
  }

  clear(): void {
    this.latest.set(null);
  }
}

const path = (url: string) => url.split(/[?#]/, 1)[0];

/**
 * A page's own GET resource, subject to the session's latest refusal (closing review of M1.5, D.1). While a 401
 * or 403 answered to any request of the console stands, the page sends no request, a request still in flight is
 * withdrawn (so its late answer is never shown), and the page shows the refusal. Retrying clears the refusal and
 * asks again; signing out or in clears it too (InventoryStore), and a 403 also opening another page. Without a refusal it is a plain httpResource.
 */
export function pageResource<T>(request: () => HttpResourceRequest | string | undefined) {
  const access = inject(ApiAccess);
  const resource = httpResource<T>(() => {
    const r = access.refusal() === null ? request() : undefined;
    return typeof r === 'string' ? { url: r } : r;
  });
  return {
    resource,
    error: computed(() => access.refusal() ?? resource.error()),
    retry(): void {
      if (access.refusal() !== null) {
        access.clear();
      } else {
        resource.reload();
      }
    },
  };
}
