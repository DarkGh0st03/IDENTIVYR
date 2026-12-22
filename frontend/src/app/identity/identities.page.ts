import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { ApiError, Codes } from './identity-ui';
import { InventoryStore } from './inventory.store';
import { IdentityRecord } from './identity.models';
import {
  OUTCOME_TEXT,
  codeText,
  distinct,
  eventValue,
  filterIdentities,
  identityOutcomes,
  label,
  pageOf,
  pageParam,
  withCurrent,
} from './view-model';
import { DebouncedSearch, queryText, repeatedParameters } from './url-state';

/**
 * Organizational identities of the evaluation (from the shared bounded listing). Search, filters and
 * presentation paging run in the browser; the filters are query parameters of the URL.
 */
@Component({
  selector: 'idv-identities-page',
  imports: [ApiError, Codes, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>Organizational identities</h2>
    <p class="hint">
      Identities anchored in the authoritative HR source. An identity's associations are the API's outcomes:
      a candidate or ambiguous association is not a confirmed one, and none of them is ownership.
    </p>
    @if (store.error(); as error) {
      <idv-api-error [error]="error" (retry)="store.reload()" />
    } @else if (store.inventory.hasValue()) {
      @let inv = store.inventory.value();
      <p class="evaluation-line" data-testid="evaluation-line">
        Evaluation of {{ inv.context.evaluatedAt }} ·
        <button type="button" class="link" data-testid="reload" (click)="store.reload()">Evaluate again</button>
      </p>
      <form class="filters" role="search" (submit)="$event.preventDefault()">
        <label for="filter-q">
          Search identifiers
          <input id="filter-q" type="search" name="q" data-testid="search" [value]="search.draft()" (input)="search.input(value($event))" />
        </label>
        <label for="filter-outcome">
          Association outcome
          <select id="filter-outcome" name="outcome" data-testid="filter-outcome" (change)="setParam('outcome', value($event))">
            <option value="" [selected]="outcome() === ''">Any</option>
            @for (o of withCurrent(outcomeChoices(), outcome()); track o) {
              <option [value]="o" [selected]="o === outcome()">{{ outcomeLabel(o) }}</option>
            }
          </select>
        </label>
        <label for="filter-finding">
          Finding
          <select id="filter-finding" name="finding" data-testid="filter-finding" (change)="setParam('finding', value($event))">
            <option value="" [selected]="finding() === ''">Any</option>
            @for (f of withCurrent(findingChoices(), finding()); track f) {
              <option [value]="f" [selected]="f === finding()">{{ code(f) }}</option>
            }
          </select>
        </label>
        <button type="button" data-testid="reset" (click)="reset()">Reset filters</button>
      </form>
      @if (repeated().length > 0) {
        <p class="notice" role="status" data-testid="repeated-parameters">
          The address repeats {{ repeated().join(', ') }}: only the first value of each is applied.
        </p>
      }
      <p aria-live="polite" data-testid="result-count">{{ page().total }} of {{ inv.identities.length }} identities</p>
      @if (page().total === 0) {
        <p data-testid="empty">
          @if (inv.identities.length === 0) {
            The evaluation reports no organizational identity (no authoritative source configured, or it has no anchor).
          } @else {
            No identity matches these filters.
          }
        </p>
      } @else {
        <div class="table-scroll" tabindex="0" role="region" aria-label="Organizational identities, scrollable">
          <table data-testid="identities">
            <thead>
              <tr>
                <th scope="col">Identity</th>
                <th scope="col">HR anchor</th>
                <th scope="col">Associations</th>
                <th scope="col">Findings</th>
              </tr>
            </thead>
            <tbody>
              @for (i of page().items; track i.identityId) {
                <tr>
                  <td>
                    <a [routerLink]="['/identities/detail']" [queryParams]="{ id: i.identityId }" class="ref-id">{{ i.identityId }}</a>
                  </td>
                  <td class="ref-id">{{ i.anchor.nativeId }}</td>
                  <td>{{ associationText(i) }}</td>
                  <td><idv-codes [codes]="i.findings" empty="None" /></td>
                </tr>
              }
            </tbody>
          </table>
        </div>
        @if (page().pages > 1) {
          <nav class="pager" aria-label="Pages">
            <button type="button" [disabled]="page().page <= 1" (click)="setParam('page', '' + (page().page - 1))">Previous</button>
            <span>Page {{ page().page }} of {{ page().pages }}</span>
            <button type="button" [disabled]="page().page >= page().pages" (click)="setParam('page', '' + (page().page + 1))">Next</button>
          </nav>
        }
      }
    } @else {
      <p data-testid="loading">Loading the inventory listing…</p>
    }
  `,
})
export class IdentitiesPage {
  protected readonly store = inject(InventoryStore);
  private readonly router = inject(Router);

  readonly q = input('', { transform: queryText });
  readonly outcome = input('', { transform: queryText });
  readonly finding = input('', { transform: queryText });
  readonly pageNumber = input('', { alias: 'page', transform: queryText });

  /** The search field: typed text, applied after a pause; superseded by any navigation (url-state.ts). */
  protected readonly search = new DebouncedSearch(() => this.q(), (value) => this.setParam('q', value));
  private readonly params = toSignal(inject(ActivatedRoute).queryParamMap);
  protected readonly repeated = computed(() => {
    const params = this.params();
    return params ? repeatedParameters(params, ['q', 'outcome', 'finding', 'page']) : [];
  });

  private readonly identities = computed<readonly IdentityRecord[]>(() =>
    this.store.inventory.hasValue() ? this.store.inventory.value().identities : [],
  );
  private readonly filtered = computed(() =>
    filterIdentities(this.identities(), { q: this.q() ?? '', outcome: this.outcome() ?? '', finding: this.finding() ?? '' }),
  );
  protected readonly page = computed(() => pageOf(this.filtered(), pageParam(this.pageNumber())));
  protected readonly outcomeChoices = computed(() => distinct(this.identities().flatMap(identityOutcomes)));
  protected readonly findingChoices = computed(() => distinct(this.identities().flatMap((i) => i.findings)));

  constructor() {
    this.store.ensureLoaded();
  }

  protected value(event: Event): string {
    return eventValue(event);
  }

  protected setParam(name: string, value: string): void {
    const params: Record<string, string | null> = { [name]: value === '' ? null : value };
    if (name !== 'page') {
      params['page'] = null;
    }
    if (name !== 'q') {
      // A filter changed while a search was still pending: the typed text goes with it, not lost or applied later.
      const pending = this.search.takePending();
      if (pending !== undefined) {
        params['q'] = pending === '' ? null : pending;
      }
    }
    void this.router.navigate([], { queryParams: params, queryParamsHandling: 'merge', replaceUrl: name === 'q' });
  }

  protected reset(): void {
    this.search.discard('');
    void this.router.navigate([], { queryParams: {} });
  }

  protected associationText(i: IdentityRecord): string {
    if (i.associations.length === 0) {
      return 'None in this evaluation';
    }
    const counts = new Map<string, number>();
    i.associations.forEach((a) => counts.set(a.outcome, (counts.get(a.outcome) ?? 0) + 1));
    return [...counts].map(([o, n]) => `${this.outcomeLabel(o)}: ${n}`).join(', ');
  }

  protected readonly withCurrent = withCurrent;

  protected outcomeLabel(value: string): string {
    return value === 'NONE' ? 'No association' : label(OUTCOME_TEXT as Record<string, { label: string }>, value);
  }

  protected code(value: string): string {
    return codeText(value);
  }
}
