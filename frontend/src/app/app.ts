import { ChangeDetectionStrategy, Component, DestroyRef, ElementRef, effect, inject } from '@angular/core';
import { NavigationEnd, Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { filter } from 'rxjs';
import { AuthService } from './auth/auth.service';
import { SessionRoles } from './auth/session-roles';

export { ADMIN_SESSION_URL } from './session.page';
export type { AdminSession } from './session.page';

/**
 * Application shell: sign-in, navigation and the views of identities, access, findings and corrections.
 *
 * The console shows what the core API returns. It makes no authorization decision: the menu leaves out what the
 * core would refuse to the roles that it reports, and a page opened by its address shows the server's refusal. Views are rendered only while signed in, so no request
 * leaves without a token, and signing out removes every view and the data they hold.
 */
@Component({
  selector: 'idv-root',
  imports: [RouterOutlet, RouterLink, RouterLinkActive],
  templateUrl: './app.html',
  styleUrl: './app.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class App {
  protected readonly productName = 'IDENTIVYR';
  protected readonly tagline = 'Unified Human & Non-Human Identity Security Platform';
  protected readonly buildStage = 'M4 identity, access and governance console (proposes corrections, approves none)';

  protected readonly auth = inject(AuthService);
  protected readonly roles = inject(SessionRoles);
  private readonly router = inject(Router);

  constructor() {
    effect(() => {
      if (this.auth.signedIn()) void this.roles.load();
    });
    // Accessibility (review item D): after a navigation to another page, move the focus to the new page's
    // heading, so that keyboard and screen reader users start from the content they asked for and hear its
    // title. A change of query parameters only (filters, paging) keeps the focus where it is.
    const host = inject(ElementRef<HTMLElement>).nativeElement as HTMLElement;
    let path: string | undefined;
    const subscription = this.router.events
      .pipe(filter((event): event is NavigationEnd => event instanceof NavigationEnd))
      .subscribe((event) => {
        const next = event.urlAfterRedirects.split(/[?#]/, 1)[0];
        const changed = path !== undefined && next !== path;
        path = next;
        if (changed) {
          setTimeout(() => focusPageHeading(host));
        }
      });
    inject(DestroyRef).onDestroy(() => subscription.unsubscribe());
  }

  protected signIn(): Promise<void> {
    // The first page depends on the account: who signs in from it goes where the console opens for them.
    return this.auth.signIn(this.router.url === '/overview' ? undefined : this.router.url);
  }

  protected signOut(): Promise<void> {
    return this.auth.signOut();
  }
}

/** Focus the page's first heading inside the main region (made focusable without entering the tab order), else main. */
function focusPageHeading(host: HTMLElement): void {
  const main = host.querySelector<HTMLElement>('#main');
  const heading = main?.querySelector<HTMLElement>('h2');
  const target = heading ?? main;
  if (!target) {
    return;
  }
  if (target === heading && !heading.hasAttribute('tabindex')) {
    heading.setAttribute('tabindex', '-1');
  }
  target.focus({ preventScroll: false });
}
