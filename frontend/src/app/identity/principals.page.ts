import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { ApiError, Outcome, PrincipalLink } from './identity-ui';
import { InventoryStore } from './inventory.store';
import { PrincipalRecord } from './identity.models';
import {
  CURRENCY_TEXT,
  NATIVE_KIND_TEXT,
  OPERATOR_TEXT,
  OUTCOME_TEXT,
  PrincipalFilter,
  PrincipalSort,
  distinct,
  eventValue,
  filterPrincipals,
  label,
  pageOf,
  pageParam,
  withCurrent,
  sortPrincipals,
} from './view-model';
import { DebouncedSearch, queryText, repeatedParameters } from './url-state';

const SORTS: ReadonlyArray<{ value: PrincipalSort; label: string }> = [
  { value: 'api', label: 'Evaluation order' },
  { value: 'source', label: 'Source' },
  { value: 'kind', label: 'Native kind' },
  { value: 'outcome', label: 'Association outcome' },
  { value: 'nativeId', label: 'Native identifier' },
];

/**
 * Principals and principal references of the evaluation. References (Kubernetes binding subjects)
 * are kept apart from principals by default: a reference is a name in a binding, not an observed
 * account.
 */
@Component({
  selector: 'idv-principals-page',
  imports: [ApiError, Outcome, PrincipalLink, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>{{ references() ? 'Principal references' : 'Principals' }}</h2>
    <nav class="tabs" aria-label="Principal views">
      <a [routerLink]="['/principals']" [class.active]="!references()" [attr.aria-current]="references() ? null : 'page'">Principals</a>
      <a
        [routerLink]="['/principals']"
        [queryParams]="{ entity: 'PRINCIPAL_REFERENCE' }"
        [class.active]="references()"
        [attr.aria-current]="references() ? 'page' : null"
        >Principal references</a
      >
    </nav>
    <p class="hint">
      @if (references()) {
        Subjects named by Kubernetes bindings. A reference is not a principal: it may name an account that
        does not exist, and its identity is never asserted.
      } @else {
        Accounts, roles and groups observed in the sources. Ownership is not derived for any of them.
      }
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
          Search
          <input id="filter-q" type="search" name="q" data-testid="search" [value]="search.draft()" (input)="search.input(value($event))" />
        </label>
        <label for="filter-source">
          Source
          <select id="filter-source" name="source" data-testid="filter-source" (change)="setParam('source', value($event))">
            <option value="" [selected]="source() === ''">Any</option>
            @for (v of withCurrent(choices().sources, source()); track v) {
              <option [value]="v" [selected]="v === source()">{{ v }}</option>
            }
          </select>
        </label>
        <label for="filter-kind">
          Native kind
          <select id="filter-kind" name="kind" data-testid="filter-kind" (change)="setParam('kind', value($event))">
            <option value="" [selected]="kind() === ''">Any</option>
            @for (v of withCurrent(choices().kinds, kind()); track v) {
              <option [value]="v" [selected]="v === kind()">{{ kindLabel(v) }}</option>
            }
          </select>
        </label>
        <label for="filter-operator">
          Operator indication
          <select id="filter-operator" name="operator" data-testid="filter-operator" (change)="setParam('operator', value($event))">
            <option value="" [selected]="operator() === ''">Any</option>
            @for (v of withCurrent(choices().operators, operator()); track v) {
              <option [value]="v" [selected]="v === operator()">{{ operatorLabel(v) }}</option>
            }
          </select>
        </label>
        <label for="filter-outcome">
          Association outcome
          <select id="filter-outcome" name="outcome" data-testid="filter-outcome" (change)="setParam('outcome', value($event))">
            <option value="" [selected]="outcome() === ''">Any</option>
            @for (v of withCurrent(choices().outcomes, outcome()); track v) {
              <option [value]="v" [selected]="v === outcome()">{{ outcomeLabel(v) }}</option>
            }
          </select>
        </label>
        <label for="filter-currency">
          Evidence currency
          <select id="filter-currency" name="currency" data-testid="filter-currency" (change)="setParam('currency', value($event))">
            <option value="" [selected]="currency() === ''">Any</option>
            @for (v of withCurrent(choices().currencies, currency()); track v) {
              <option [value]="v" [selected]="v === currency()">{{ currencyLabel(v) }}</option>
            }
          </select>
        </label>
        <label for="filter-sort">
          Sort by
          <select id="filter-sort" name="sort" data-testid="sort" (change)="setParam('sort', value($event) === 'api' ? '' : value($event))">
            @for (s of sorts; track s.value) {
              <option [value]="s.value" [selected]="s.value === sortValue()">{{ s.label }}</option>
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
      <p aria-live="polite" data-testid="result-count">{{ page().total }} of {{ population().length }} {{ references() ? 'references' : 'principals' }}</p>
      @if (page().total === 0) {
        <p data-testid="empty">
          @if (population().length === 0) {
            The evaluation reports none. This describes the evaluated sources only; sources that were not evaluated are listed on the overview.
          } @else {
            Nothing matches these filters.
          }
        </p>
      } @else {
        <div class="table-scroll" tabindex="0" role="region" aria-label="Principals, scrollable">
          <table data-testid="principals">
            <thead>
              <tr>
                <th scope="col">{{ references() ? 'Reference' : 'Principal' }}</th>
                <th scope="col">Native kind</th>
                <th scope="col">Operator indication</th>
                <th scope="col">Association</th>
                <th scope="col">Identity</th>
                <th scope="col">Ownership</th>
              </tr>
            </thead>
            <tbody>
              @for (p of page().items; track trackKey(p)) {
                <tr>
                  <td><idv-principal-link [ref]="p.ref" /></td>
                  <td>{{ kindLabel(p.classification.nativeKind) }}</td>
                  <td>{{ operatorLabel(p.classification.operator) }}</td>
                  <td><idv-outcome [outcome]="p.association.outcome" [currency]="p.association.currency" /></td>
                  <td>
                    @if (p.association.identityId; as id) {
                      <a [routerLink]="['/identities/detail']" [queryParams]="{ id }" class="ref-id">{{ id }}</a>
                    } @else if (p.association.candidates.length > 0) {
                      {{ p.association.candidates.length }} {{ p.association.candidates.length === 1 ? 'candidate' : 'candidates' }}
                    } @else {
                      <span class="muted">None</span>
                    }
                  </td>
                  <td>Undetermined</td>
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
export class PrincipalsPage {
  protected readonly store = inject(InventoryStore);
  private readonly router = inject(Router);
  protected readonly sorts = SORTS;

  readonly q = input('', { transform: queryText });
  readonly source = input('', { transform: queryText });
  readonly kind = input('', { transform: queryText });
  readonly technicalClass = input('', { transform: queryText });
  readonly operator = input('', { transform: queryText });
  readonly outcome = input('', { transform: queryText });
  readonly currency = input('', { transform: queryText });
  readonly entity = input('', { transform: queryText });
  readonly sort = input('', { transform: queryText });
  readonly pageNumber = input('', { alias: 'page', transform: queryText });

  /** The search field: typed text, applied after a pause; superseded by any navigation (url-state.ts). */
  protected readonly search = new DebouncedSearch(() => this.q(), (value) => this.setParam('q', value));
  private readonly params = toSignal(inject(ActivatedRoute).queryParamMap);
  protected readonly repeated = computed(() => {
    const params = this.params();
    return params ? repeatedParameters(params, ['q', 'source', 'kind', 'technicalClass', 'operator', 'outcome', 'currency', 'entity', 'sort', 'page']) : [];
  });

  protected readonly references = computed(() => this.entity() === 'PRINCIPAL_REFERENCE');
  protected readonly sortValue = computed<PrincipalSort>(() =>
    SORTS.some((s) => s.value === this.sort()) ? (this.sort() as PrincipalSort) : 'api',
  );
  protected readonly population = computed<readonly PrincipalRecord[]>(() => {
    if (!this.store.inventory.hasValue()) {
      return [];
    }
    const inv = this.store.inventory.value();
    return this.references() ? inv.references : inv.principals;
  });
  protected readonly choices = computed(() => {
    const all = this.population();
    return {
      sources: distinct(all.map((p) => p.ref.source)),
      kinds: distinct(all.map((p) => p.classification.nativeKind)),
      operators: distinct(all.map((p) => p.classification.operator)),
      outcomes: distinct(all.map((p) => p.association.outcome)),
      currencies: distinct(all.map((p) => p.association.currency)),
    };
  });
  private readonly filter = computed<PrincipalFilter>(() => ({
    q: this.q() ?? '',
    source: this.source() ?? '',
    kind: this.kind() ?? '',
    technicalClass: this.technicalClass() ?? '',
    operator: this.operator() ?? '',
    outcome: this.outcome() ?? '',
    currency: this.currency() ?? '',
    entity: '',
  }));
  protected readonly page = computed(() =>
    pageOf(sortPrincipals(filterPrincipals(this.population(), this.filter()), this.sortValue()), pageParam(this.pageNumber())),
  );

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
    void this.router.navigate([], { queryParams: this.references() ? { entity: 'PRINCIPAL_REFERENCE' } : {} });
  }

  protected trackKey(p: PrincipalRecord): string {
    return `${p.ref.source}\u0000${p.ref.type}\u0000${p.ref.nativeId}`;
  }

  protected kindLabel(value: string): string {
    return label(NATIVE_KIND_TEXT as Record<string, string>, value);
  }
  protected operatorLabel(value: string): string {
    return label(OPERATOR_TEXT as Record<string, string>, value);
  }
  protected readonly withCurrent = withCurrent;

  protected outcomeLabel(value: string): string {
    return label(OUTCOME_TEXT as Record<string, { label: string }>, value);
  }
  protected currencyLabel(value: string): string {
    return label(CURRENCY_TEXT as Record<string, { label: string }>, value);
  }
}
