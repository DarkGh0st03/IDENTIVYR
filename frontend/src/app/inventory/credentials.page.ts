import { ChangeDetectionStrategy, Component, ElementRef, computed, inject, input, linkedSignal, viewChild } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router } from '@angular/router';
import { AccessRefusalView } from '../access/access-refusal';
import { visible } from '../access/access-text';
import { pageResource } from '../auth/api-access';
import { listingMoved } from '../governance/governance-api';
import { textOf } from '../governance/governance-text';
import { ObjectRefView } from '../governance/governance-ui';
import { queryText, repeatedParameters } from '../identity/url-state';
import { eventValue, withCurrent } from '../identity/view-model';
import { Credential, CredentialPage, NotRead } from './credentials.models';
import {
  CredentialFilter, EXPIRIES, NO_FILTER, PERSISTENT, SYSTEMS, VALUE_FILTERS, credentialsRequest, invalidCredentialFilters, isCredentialPage, sameFilter,
  sameOnEveryPage,
} from './credentials-api';
import { CredentialCoverage, CredentialRows } from './credentials-parts';
import { EXPIRY_TEXT, PERSISTENT_TEXT, SYSTEM_TEXT, aboutRef, filterText, notReadMeaning } from './credentials-text';
import { ListPlace } from './list-place';

/**
 * Which credentials were observed, whose they are and when they end (UIR-004), read-only. The filters are closed words and are in
 * the address; the cursor is not. They are applied with a button: each reading takes a turn among the questions about access.
 */
@Component({
  selector: 'idv-credentials-page',
  imports: [AccessRefusalView, CredentialCoverage, CredentialRows, ObjectRefView],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>Credentials</h2>
    <p class="hint">
      Which passwords and Secrets the sources tell of, whose they are and when they end. Never a password, a hash or a key: the core does not have
      them.
    </p>
    <form class="filters" role="search" (submit)="$event.preventDefault(); apply()">
      <label for="credential-list">
        List
        <select id="credential-list" data-testid="filter-list" (change)="set('list', $event)">
          <option value="" [selected]="draft().list === ''">Credentials</option>
          <option value="missing" [selected]="draft().list === 'missing'">Objects that were not read</option>
        </select>
      </label>
      <label for="credential-source">
        Source
        <select id="credential-source" data-testid="filter-source" (change)="set('source', $event)">
          <option value="" [selected]="draft().source === ''">Any</option>
          @for (s of sources(); track s) {
            <option [value]="s" [selected]="s === draft().source">{{ show(s) }}</option>
          }
        </select>
      </label>
      <label for="credential-system">
        System
        <select id="credential-system" data-testid="filter-system" (change)="set('system', $event)">
          <option value="" [selected]="draft().system === ''">Any</option>
          @for (s of systems; track s) {
            <option [value]="s" [selected]="s === draft().system">{{ text(texts.system, s) }}</option>
          }
        </select>
      </label>
      @if (draft().list === '') {
        <label for="credential-password">
          Expiry of the password
          <select id="credential-password" data-testid="filter-password" (change)="set('passwordExpiry', $event)">
            <option value="" [selected]="draft().passwordExpiry === ''">Any</option>
            @for (e of expiries; track e) {
              <option [value]="e" [selected]="e === draft().passwordExpiry">{{ text(texts.expiry, e) }}</option>
            }
          </select>
        </label>
        <label for="credential-account">
          Expiry of the account
          <select id="credential-account" data-testid="filter-account" (change)="set('accountExpiry', $event)">
            <option value="" [selected]="draft().accountExpiry === ''">Any</option>
            @for (e of expiries; track e) {
              <option [value]="e" [selected]="e === draft().accountExpiry">{{ text(texts.expiry, e) }}</option>
            }
          </select>
        </label>
        <label for="credential-persistent">
          Persistence
          <select id="credential-persistent" data-testid="filter-persistent" (change)="set('persistent', $event)">
            <option value="" [selected]="draft().persistent === ''">Any</option>
            @for (p of persistences; track p) {
              <option [value]="p" [selected]="p === draft().persistent">{{ text(texts.persistent, p) }}</option>
            }
          </select>
        </label>
      }
      <button type="submit" data-testid="apply">Read</button>
      <button type="button" data-testid="reset" (click)="reset()">Read without filters</button>
    </form>
    <p class="hint" role="status" data-testid="not-applied">{{ pending() ? 'You changed the filters. The list is still the one of before, until you press Read.' : '' }}</p>
    <p class="visually-hidden" role="status" data-testid="announcement">{{ announcement() }}</p>
    @if (repeated().length > 0) {
      <p class="notice" role="status" data-testid="repeated-parameters">
        The address repeats {{ repeated().join(', ') }}: only the first value of each is applied.
      </p>
    }
    <div #results tabindex="-1" role="region" aria-label="Results" data-testid="results">
      @if (invalid().length > 0) {
        <div class="alert" role="alert" data-testid="invalid-filter">
          <strong>Filter not valid</strong>
          <p>The address has a value that does not exist, or that does not go with the others: {{ invalid().join(', ') }}. Nothing was asked.</p>
        </div>
      } @else if (moved(); as why) {
        <div class="notice" role="alert" data-testid="listing-moved">
          @if (why === 'expired') {
            <strong>This list expired</strong>
            <p>A list can be continued for 10 minutes from its first page. Start again from there.</p>
          } @else {
            <strong>A source was read again</strong>
            <p>What you read so far, with its numbers, is no longer what the core knows. Start again from the first page.</p>
          }
          <button type="button" data-testid="first-page" (click)="restart()">From the start</button>
        </div>
      } @else if (page.error()) {
        <idv-access-refusal [error]="page.error()" conclusion="There is no list. This does not mean that there are no credentials." (retry)="again()" />
      } @else if (reading.hasValue()) {
        @if (listing(); as d) {
          <p class="evaluation-line" data-testid="time-of-list">As of {{ d.evaluatedAt }}. For: {{ filterOf(filter()) }}.</p>
          <idv-credential-coverage [page]="d" [missingQuery]="filter().list === '' && missingCount() > 0 ? missingQuery() : null" />
          @if (filter().list === 'missing') {
            <p data-testid="result-count">{{ d.counts.matching }} {{ d.counts.matching === 1 ? 'object was' : 'objects were' }} not read. {{ range() }}</p>
            @if (d.entries.length > 0) {
              <ul data-testid="missing-objects">
                @for (m of notRead(); track $index) {
                  <li>
                    @if (about(m); as ref) {
                      <idv-object-ref [ref]="ref" />
                    } @else {
                      {{ show(m.source ?? '') }} <bdi class="ref-id">{{ show(m.about ?? '') }}</bdi>
                    }
                    <br /><span class="code">{{ show(m.reason) }}</span>
                    @if (!meaning(m.reason)) {
                      {{ show(m.detail) }}
                    }
                  </li>
                }
              </ul>
            }
          } @else {
            <p data-testid="result-count">
              {{ d.counts.matching }} {{ d.counts.matching === 1 ? 'credential' : 'credentials' }}{{ narrowed() ? ' of ' + d.counts.credentials + ' in what was read' : ' in what was read' }}. {{ range() }}
            </p>
            @if (d.entries.length === 0) {
              <p data-testid="empty">
                {{ narrowed() && d.counts.credentials > 0 ? 'None has these values.' : 'What was read gives no entry.' }} This does not mean that there are no
                credentials: what was not read is not counted, and some kinds are never in this list.
              </p>
            } @else {
              <p>
                Each date is what the source said when it was observed, against the time of this list. A password can have been changed since.
              </p>
              <idv-credential-rows [entries]="credentials()" />
            }
          }
          @if (place.later() || d.next !== null) {
            <nav class="pager" aria-label="Pages">
              <button type="button" data-testid="from-start" [disabled]="!place.later()" (click)="restart()">From the start</button>
              <button type="button" data-testid="next" [disabled]="d.next === null" (click)="following(d)">Next</button>
            </nav>
          }
          <details>
            <summary>What this list never has</summary>
            <ul data-testid="limits">
              @for (l of d.limits; track $index) {
                <li>{{ show(l) }}</li>
              }
            </ul>
          </details>
        } @else {
          <div class="alert" role="alert" data-testid="malformed">
            <strong>Unexpected response</strong>
            <p>
              The core answered in a form this console does not know, or that contradicts itself or the filters. This is not an empty list: conclude
              nothing from it.
            </p>
            <button type="button" data-testid="first-page" (click)="restartAndAsk()">From the start</button>
          </div>
        }
      } @else {
        <p data-testid="loading">Reading the credentials. It can take some seconds, and waits for its turn.</p>
      }
    </div>
  `,
})
export class CredentialsPage {
  private readonly router = inject(Router);
  protected readonly systems = SYSTEMS;
  protected readonly expiries = EXPIRIES;
  protected readonly persistences = PERSISTENT;
  protected readonly show = visible;
  protected readonly text = textOf;
  protected readonly filterOf = filterText;
  protected readonly about = aboutRef;
  protected readonly meaning = notReadMeaning;
  protected readonly texts = { system: SYSTEM_TEXT, expiry: EXPIRY_TEXT, persistent: PERSISTENT_TEXT };

  readonly source = input('', { transform: queryText });
  readonly system = input('', { transform: queryText });
  readonly passwordExpiry = input('', { transform: queryText });
  readonly accountExpiry = input('', { transform: queryText });
  readonly persistent = input('', { transform: queryText });
  readonly list = input('', { transform: queryText });

  private readonly params = toSignal(inject(ActivatedRoute).queryParamMap);
  protected readonly repeated = computed(() => {
    const params = this.params();
    return params ? repeatedParameters(params, Object.keys(NO_FILTER)) : [];
  });

  /** What the list is for: the address says it. */
  protected readonly filter = computed<CredentialFilter>(
    () => ({
      source: this.source(), system: this.system(), passwordExpiry: this.passwordExpiry(), accountExpiry: this.accountExpiry(),
      persistent: this.persistent(), list: this.list(),
    }),
    { equal: sameFilter },
  );
  /** What the form says, until it is applied. */
  protected readonly draft = linkedSignal<CredentialFilter>(() => this.filter());
  protected readonly pending = computed(() => !sameFilter(this.draft(), this.filter()));
  protected readonly invalid = computed(() => invalidCredentialFilters(this.filter()));
  protected readonly narrowed = computed(() => VALUE_FILTERS.some((k) => this.filter()[k] !== ''));

  protected readonly place = new ListPlace(() => this.filter());
  protected readonly page = pageResource<CredentialPage>(() =>
    this.invalid().length > 0 ? undefined : credentialsRequest(this.filter(), this.place.now().cursor),
  );
  protected readonly reading = this.page.resource;
  protected readonly listing = computed(() => {
    const value: unknown = this.reading.hasValue() ? this.reading.value() : null;
    return isCredentialPage(value, this.filter(), this.place.now()) ? value : null;
  });
  protected readonly credentials = computed(() => (this.listing()?.entries ?? []) as Credential[]);
  protected readonly notRead = computed(() => (this.listing()?.entries ?? []) as NotRead[]);
  protected readonly missingCount = computed(() => (this.listing()?.missing.objects ?? []).length);
  protected readonly moved = computed(() => listingMoved(this.page.error(), this.place.now().cursor));
  protected readonly missingQuery = computed<Record<string, string>>(() => {
    const { source, system } = this.filter();
    return { list: 'missing', ...(source ? { source } : {}), ...(system ? { system } : {}) };
  });
  protected readonly range = computed(() => {
    const { before } = this.place.now();
    const shown = this.listing()?.entries.length ?? 0;
    return shown === 0 ? '' : `Here from ${before + 1} to ${before + shown}.`;
  });

  /** Sources of the lists read so far, and the one in the address. */
  protected readonly sources = linkedSignal<readonly string[], readonly string[]>({
    source: () => (this.listing()?.sources ?? []).map((s) => s.source),
    computation: (seen, previous) => withCurrent([...new Set([...(previous?.value ?? []), ...seen])].sort(), this.source()),
  });

  /** Said by a region that is always there. Errors are alerts of their own. */
  protected readonly announcement = computed(() => {
    if (this.invalid().length > 0 || this.page.error()) {
      return '';
    }
    if (!this.reading.hasValue()) {
      return 'Reading the credentials';
    }
    const d = this.listing();
    return d === null ? '' : `${d.counts.matching} ${this.filter().list === 'missing' ? 'not read' : 'found'}. ${this.range()}`;
  });

  /** Always there: the button that was pressed can go away with the old entries, and the focus must not go with it. */
  private readonly results = viewChild.required<ElementRef<HTMLElement>>('results');

  protected set(name: keyof CredentialFilter, event: Event): void {
    const value = eventValue(event);
    this.draft.update((f) => {
      const next = { ...f, [name]: value };
      return next.list === 'missing' ? { ...next, passwordExpiry: '', accountExpiry: '', persistent: '' } : next;
    });
  }

  /** The same filters again are another reading, from the first page. */
  protected apply(): void {
    this.results().nativeElement.focus();
    if (this.pending()) {
      void this.router.navigate([], { queryParams: Object.fromEntries(Object.entries(this.draft()).filter(([, v]) => v !== '')) });
    } else if (this.invalid().length === 0) {
      this.restartAndAsk();
    }
  }

  protected reset(): void {
    this.draft.set(NO_FILTER);
    this.apply();
  }

  protected following(d: CredentialPage): void {
    if (d.next !== null) {
      this.results().nativeElement.focus();
      this.place.following(d.next, d.entries.length, sameOnEveryPage(d));
    }
  }

  protected restart(): void {
    this.results().nativeElement.focus();
    this.place.restart();
  }

  /** From a later page the first is another request. The first page itself is asked for again. */
  protected restartAndAsk(): void {
    const later = this.place.later();
    this.restart();
    if (!later) {
      this.page.retry();
    }
  }

  protected again(): void {
    this.results().nativeElement.focus();
    this.page.retry();
  }
}
