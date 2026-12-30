import { httpResource } from '@angular/common/http';
import { Injectable, computed, effect, inject, signal } from '@angular/core';
import { ApiAccess } from '../auth/api-access';
import { AuthService } from '../auth/auth.service';
import { IDENTITY_INVENTORY_URL } from './identity-api';
import { IdentityInventoryDocument } from './identity.models';

/**
 * The bounded inventory listing, loaded once per signed-in session and shared by the identity and
 * principal lists. It is reloaded only when the administrator asks. Signing out (or token expiry)
 * clears it: the request is withdrawn and the resource returns to idle, so no data outlives the
 * session. A 401 or 403 answered to ANY request of the console clears it too (ApiAccess): what was loaded
 * before the refusal is not shown afterwards, and the refusal is shown instead (error), with no new request
 * until the administrator asks, or, after a 403, opens another page.
 *
 * Not a cache with expiry: one evaluation, shown with its evaluation time, until reloaded.
 */
@Injectable({ providedIn: 'root' })
export class InventoryStore {
  private readonly auth = inject(AuthService);
  private readonly access = inject(ApiAccess);
  private readonly requested = signal(false);

  readonly inventory = httpResource<IdentityInventoryDocument>(() =>
    this.auth.signedIn() && this.requested() && this.access.refusal() === null ? IDENTITY_INVENTORY_URL : undefined,
  );

  /** The listing's own error, or the API's latest refusal of the session (which withdrew the listing). */
  readonly error = computed(() => this.inventory.error() ?? this.access.refusal() ?? undefined);

  constructor() {
    effect(() => {
      if (!this.auth.signedIn()) {
        this.requested.set(false);
        this.access.clear();
      }
    });
    effect(() => {
      if (this.access.refusal() !== null) {
        this.requested.set(false);
      }
    });
  }

  /** Loads the listing if it has not been requested in this session; while a refusal stands, when it no longer does. */
  ensureLoaded(): void {
    this.requested.set(true);
  }

  /** A new evaluation, on the administrator's request only. */
  reload(): void {
    this.access.clear();
    if (this.requested()) {
      this.inventory.reload();
    } else {
      this.requested.set(true);
    }
  }
}
