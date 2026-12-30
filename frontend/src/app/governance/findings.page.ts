import { ChangeDetectionStrategy, Component, ElementRef, computed, inject, input, linkedSignal, viewChild } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { pageResource } from '../auth/api-access';
import { ApiError } from '../identity/identity-ui';
import { queryText, repeatedParameters } from '../identity/url-state';
import { eventValue, withCurrent } from '../identity/view-model';
import { FindingFilter, RULES, SEVERITIES, answersFilter, findingsRequest, invalidFilters, isRule, listingMoved } from './governance-api';
import { FindingPage } from './governance.models';
import { KIND_TEXT, SEVERITY_TEXT, STATE_TEXT, blindSpots, changeText, contradictsItself, isBlind, problemText, ruleText, textOf, titleText } from './governance-text';
import { EvaluationLine, ExceptionView, FindingObject, GOVERNANCE_ERRORS } from './governance-ui';

/**
 * The findings of the governance rules (M3-C), read-only. The filters are in the address; the cursor is not, because it
 * expires in minutes and belongs to one evaluation.
 */
@Component({
  selector: 'idv-findings-page',
  imports: [ApiError, EvaluationLine, ExceptionView, FindingObject, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>Findings</h2>
    <p class="hint">
      Where the observed state differs from what was declared or approved, and which controls could not see.
      <a routerLink="/findings/evaluation">What the latest evaluation covered</a>
    </p>
    <form class="filters" role="search" (submit)="$event.preventDefault()">
      <label for="finding-state">
        State
        <select id="finding-state" data-testid="filter-state" (change)="setParam('state', value($event))">
          <option value="" [selected]="state() === '' || state() === 'open'">Open</option>
          <option value="closed" [selected]="state() === 'closed'">Closed</option>
          <option value="all" [selected]="state() === 'all'">Open and closed</option>
        </select>
      </label>
      <label for="finding-rule">
        Rule
        <select id="finding-rule" data-testid="filter-rule" (change)="setParam('rule', value($event))">
          <option value="" [selected]="rule() === ''">Any</option>
          @for (r of rules(); track r) {
            <option [value]="r" [selected]="r === rule()">{{ r }}: {{ ruleText(r) }}</option>
          }
        </select>
      </label>
      <label for="finding-severity">
        Severity
        <select id="finding-severity" data-testid="filter-severity" (change)="setParam('severity', value($event))">
          <option value="" [selected]="severity() === ''">Any</option>
          @for (s of severities; track s) {
            <option [value]="s" [selected]="s === severity()">{{ text(texts.severity, s) }}</option>
          }
        </select>
      </label>
      <label for="finding-source">
        Source
        <select id="finding-source" data-testid="filter-source" (change)="setParam('source', value($event))">
          <option value="" [selected]="source() === ''">Any</option>
          @for (s of sources(); track s) {
            <option [value]="s" [selected]="s === source()">{{ show(s) }}</option>
          }
        </select>
      </label>
      <button type="button" data-testid="reset" (click)="reset()">Reset filters</button>
    </form>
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
          <p>The address has a value that does not exist for: {{ invalid().join(', ') }}. Nothing was asked. Reset the filters.</p>
        </div>
      } @else if (moved(); as why) {
        <div class="notice" role="alert" data-testid="listing-moved">
          <strong>{{ why === 'expired' ? 'This listing expired' : 'A new evaluation was recorded' }}</strong>
          <p>The pages read so far and the next ones would not belong together. Start again from the first page.</p>
          <button type="button" data-testid="first-page" (click)="restart()">First page</button>
        </div>
      } @else if (page.error()) {
        <idv-api-error [error]="page.error()" [details]="errors" (retry)="again()" />
      } @else if (unasked()) {
        <div class="alert" role="alert" data-testid="unasked">
          <strong>The answer does not match the filters</strong>
          <p>It has findings that were not asked for, so none is shown. Nothing is concluded about those that were.</p>
        </div>
      } @else if (listing.hasValue()) {
        @let doc = listing.value();
        <idv-evaluation-line [evaluation]="doc.evaluation" />
        @if (doc.evaluation) {
          <p data-testid="result-count">
            @if (doc.findings.length > 0) {
              {{ doc.findings.length }} {{ doc.findings.length === 1 ? 'finding' : 'findings' }} on page {{ cursors().length + 1 }}.
            }
            {{ doc.evaluation.openFindings }} open in all, blind controls included.
          </p>
          @if (doc.findings.length === 0) {
            <p data-testid="empty">
              {{ emptyText(doc) }}
              {{ blind(doc) ? 'What could not be evaluated is not counted here.' : '' }}
            </p>
            @if (filter().rule === 'G08') {
              <p data-testid="database-limits">
                G08 judges only the PostgreSQL servers whose privileges the declarations list in full, and not everything on them: SELECT given on
                every column of a table, for example, gives no finding. <a routerLink="/findings/evaluation">What the latest evaluation covered</a>
              </p>
            }
            @if (filter().rule === 'G09') {
              <p data-testid="midpoint-limits">
                G09 judges only the groups that the declarations entrust to a midPoint, and the accounts tied to them.
                <a routerLink="/findings/evaluation">What the latest evaluation covered</a>
              </p>
            }
            @if (filter().rule === 'G10') {
              <p data-testid="credential-limits">
                G10 judges only the accounts of the sources and types that the declarations give a credential policy,
                and only what is read of them.
                <a routerLink="/findings/evaluation">What the latest evaluation covered</a>
              </p>
            }
          } @else {
            <div class="table-scroll" tabindex="0" role="region" aria-label="Findings, scrollable">
              <table data-testid="findings">
                <thead>
                  <tr>
                    <th scope="col">Severity</th>
                    <th scope="col">Finding</th>
                    <th scope="col">Object</th>
                    <th scope="col">State</th>
                    <th scope="col">Opened</th>
                  </tr>
                </thead>
                <tbody>
                  @for (f of doc.findings; track f.id) {
                    <tr>
                      <td>
                        <span class="tag" [class]="'tag tag-severity-' + (f.severity === 'HIGH' ? 'high' : 'other')">{{ text(texts.severity, f.severity) }}</span>
                      </td>
                      <td>
                        <a [routerLink]="['/findings/detail']" [queryParams]="{ id: f.id }">{{ f.rule }}: {{ titleOf(f.rule, f.kind) }}</a>
                        <br />{{ text(texts.kind, f.kind) }}@if (f.problem) {: {{ problemOf(f.kind, f.problem) }}}
                      </td>
                      <td><idv-finding-object [finding]="f" /></td>
                      <td>
                        <strong>{{ text(texts.state, f.state) }}</strong>&ngsp;
                        @if (f.reopened) {
                          <span class="tag tag-candidate">Reopened</span>
                        }
                        <br />{{ changeText(f, f.change) }}
                        @if (contradicts(f)) {
                          <br /><span class="tag tag-candidate" data-testid="contradiction">State and change disagree: do not take it as closed</span>
                        }
                        @if (f.exception; as x) {
                          <br /><idv-exception [exception]="x" />
                        }
                      </td>
                      <td>{{ f.openedAt }}</td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          }
          @if (cursors().length > 0 || doc.next) {
            <nav class="pager" aria-label="Pages">
              <button type="button" data-testid="previous" [disabled]="cursors().length === 0" (click)="previous()">Previous</button>
              <span>Page {{ cursors().length + 1 }}</span>
              <button type="button" data-testid="next" [disabled]="!doc.next" (click)="following(doc.next)">Next</button>
            </nav>
          }
        }
      } @else {
        <p data-testid="loading">Loading the findings…</p>
      }
    </div>
  `,
})
export class FindingsPage {
  private readonly router = inject(Router);
  protected readonly ruleText = ruleText;
  protected readonly severities = SEVERITIES;
  protected readonly errors = GOVERNANCE_ERRORS;
  protected readonly text = textOf;
  protected readonly problemOf = problemText;
  protected readonly titleOf = titleText;
  protected readonly show = visible;
  protected readonly changeText = changeText;
  protected readonly contradicts = contradictsItself;
  protected readonly texts = {
    severity: SEVERITY_TEXT, state: STATE_TEXT, kind: KIND_TEXT,
  };

  readonly rule = input('', { transform: queryText });
  readonly severity = input('', { transform: queryText });
  readonly state = input('', { transform: queryText });
  readonly source = input('', { transform: queryText });

  private readonly params = toSignal(inject(ActivatedRoute).queryParamMap);
  protected readonly repeated = computed(() => {
    const params = this.params();
    return params ? repeatedParameters(params, ['rule', 'severity', 'state', 'source']) : [];
  });

  protected readonly filter = computed<FindingFilter>(
    () => ({ rule: this.rule(), severity: this.severity(), state: this.state(), source: this.source() }),
    { equal: (a, b) => a.rule === b.rule && a.severity === b.severity && a.state === b.state && a.source === b.source },
  );
  protected readonly invalid = computed(() => invalidFilters(this.filter()));
  protected readonly filtered = computed(() => {
    const f = this.filter();
    return f.rule !== '' || f.severity !== '' || f.source !== '' || (f.state !== '' && f.state !== 'open');
  });

  /** The cursors of the pages after the first, up to the one shown. Other filters start from the first page. */
  protected readonly cursors = linkedSignal<FindingFilter, readonly string[]>({ source: () => this.filter(), computation: () => [] });
  private readonly cursor = computed(() => this.cursors().at(-1) ?? null);

  protected readonly page = pageResource<FindingPage>(() =>
    this.invalid().length > 0 ? undefined : findingsRequest(this.filter(), this.cursor()),
  );
  protected readonly listing = this.page.resource;
  protected readonly unasked = computed(() => this.listing.hasValue() && !this.listing.value().findings.every((f) => answersFilter(f, this.filter())));
  /** Always there: the button that asked for other results goes away with the old ones, and the focus must not go with it. */
  private readonly results = viewChild.required<ElementRef<HTMLElement>>('results');
  protected readonly moved = computed(() => listingMoved(this.page.error(), this.cursor()));

  /** Sources seen in this listing, and the one in the address: the API has no list of its own. */
  protected readonly sources = linkedSignal<readonly string[], readonly string[]>({
    source: () => (this.listing.hasValue() ? this.listing.value().findings.map((f) => f.object.source) : []),
    computation: (seen, previous) => withCurrent([...new Set([...(previous?.value ?? []), ...seen])].sort(), this.source()),
  });

  /** The rules it knows, those seen in this listing and the one in the address: a rule that is not known can be chosen too. */
  protected readonly rules = linkedSignal<readonly string[], readonly string[]>({
    source: () => (this.listing.hasValue() ? this.listing.value().findings.map((f) => f.rule) : []),
    computation: (seen, previous) => withCurrent([...new Set([...RULES, ...(previous?.value ?? []), ...seen.filter(isRule)])].sort(), isRule(this.rule()) ? this.rule() : ''),
  });

  /** Said by a region that is always there: one that appears with its text is often not read. Errors are alerts of their own. */
  protected readonly announcement = computed(() => {
    if (this.invalid().length > 0 || this.page.error() || this.unasked()) {
      return '';
    }
    if (!this.listing.hasValue()) {
      return 'Loading the findings';
    }
    const { evaluation, findings } = this.listing.value();
    return evaluation === null
      ? 'Never evaluated'
      : `${findings.length} ${findings.length === 1 ? 'finding' : 'findings'} on page ${this.cursors().length + 1}. ${blindSpots(evaluation)}`;
  });

  /** "No open finding" only if the whole evaluation says so too, not because this page is empty. */
  protected emptyText(doc: FindingPage): string {
    if (this.filtered()) {
      return this.cursors().length > 0 ? 'No other finding matches these filters.' : 'No finding matches these filters.';
    }
    return this.cursors().length === 0 && doc.evaluation?.openFindings === 0
      ? 'No open finding among what could be evaluated.'
      : 'This page lists no finding, but the evaluation counts open ones.';
  }

  protected value(event: Event): string {
    return eventValue(event);
  }

  protected blind(doc: FindingPage): boolean {
    return doc.evaluation !== null && isBlind(doc.evaluation);
  }

  protected setParam(name: string, value: string): void {
    void this.router.navigate([], { queryParams: { [name]: value === '' ? null : value }, queryParamsHandling: 'merge' });
  }

  protected reset(): void {
    void this.router.navigate([], { queryParams: {} });
  }

  protected following(next: string | null): void {
    if (next !== null) {
      this.ask(() => this.cursors.update((c) => [...c, next]));
    }
  }

  protected previous(): void {
    this.ask(() => this.cursors.update((c) => c.slice(0, -1)));
  }

  protected restart(): void {
    this.ask(() => this.cursors.set([]));
  }

  protected again(): void {
    this.ask(() => this.page.retry());
  }

  private ask(change: () => void): void {
    this.results().nativeElement.focus();
    change();
  }
}
