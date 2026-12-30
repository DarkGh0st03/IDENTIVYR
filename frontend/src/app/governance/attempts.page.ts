import { ChangeDetectionStrategy, Component, ElementRef, computed, viewChild } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { pageResource } from '../auth/api-access';
import { ApiError } from '../identity/identity-ui';
import { listingMoved } from './governance-api';
import { textOf } from './governance-text';
import { GOVERNANCE_ERRORS } from './governance-ui';
import { ATTEMPTS_URL, isAttemptPage, pageRequest } from './history-api';
import { AttemptPage } from './history.models';
import { ATTEMPT_TEXT, NO_OUTCOME, NO_TRACE, isKnownState } from './history-text';
import { AttemptReason, CursorPages, EvaluationViews } from './history-ui';

/** Every attempt to evaluate, also the ones that recorded no evaluation (FR-103, UIR-012). */
@Component({
  selector: 'idv-attempts-page',
  imports: [ApiError, AttemptReason, EvaluationViews, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>Attempts to evaluate</h2>
    <idv-evaluation-views (again)="readAgain()" />
    <p class="hint">
      Each time the governance rules were run, and how it ended, as the ledger has it. {{ noTrace }}
      Discoveries are not here: see <a routerLink="/sources">Sources</a>.
    </p>
    <p class="visually-hidden" role="status" data-testid="announcement">{{ announcement() }}</p>
    <div #results tabindex="-1" role="region" aria-label="Attempts" data-testid="results">
      @if (expired()) {
        <div class="notice" role="alert" data-testid="listing-moved">
          <strong>This listing expired</strong>
          <p>A listing can be continued for 10 minutes from its first page. Start again from there.</p>
          <button type="button" data-testid="first-page" (click)="ask(restart)">First page</button>
        </div>
      } @else if (page.error()) {
        <idv-api-error [error]="page.error()" [details]="errors" (retry)="ask(again)" />
      } @else if (reading.hasValue()) {
        @if (listing(); as list) {
          @if (list.attempts.length > 0) {
            <p data-testid="result-count">{{ list.attempts.length }} {{ list.attempts.length === 1 ? 'attempt' : 'attempts' }} on page {{ pages.number() }}, the one that began last first.</p>
            <div class="table-scroll" tabindex="0" role="region" aria-label="Attempts to evaluate, scrollable">
              <table class="many-columns" data-testid="attempts">
                <thead>
                  <tr>
                    <th scope="col">Began (UTC)</th>
                    <th scope="col">How it ended</th>
                    <th scope="col">Ended (UTC)</th>
                    <th scope="col">Declarations</th>
                  </tr>
                </thead>
                <tbody>
                  @for (a of list.attempts; track a.id) {
                    <tr>
                      <td>{{ a.startedAt }}</td>
                      <td>
                        <span class="tag" [class.tag-candidate]="a.state !== 'RECORDED'">{{ show(state(a.state)) }}</span>&ngsp;
                        @if (a.evaluation !== null) {
                          <a [routerLink]="['/findings/evaluations', a.evaluation]">Evaluation {{ a.evaluation }}</a>
                        }
                        @if (a.reason; as code) {
                          <div><idv-attempt-reason [code]="code" /></div>
                        }
                        @if (a.state === 'OUTCOME_NOT_RECORDED') {
                          <div>{{ noOutcome }}</div>
                        } @else if (!known(a.state)) {
                          <div>This console does not know this state. Do not take it for a success.</div>
                        }
                      </td>
                      <td>{{ a.endedAt ?? 'Not recorded' }}</td>
                      <td>
                        @if (a.declarations; as d) {
                          Version {{ d.version }} <span class="digest">{{ show(d.digest) }}</span>
                        } @else {
                          Not recorded
                        }
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          } @else if (list.next !== null) {
            <p class="notice" data-testid="empty-part">No attempt in this part of the ledger. There may be older ones: go on to the next page.</p>
          } @else if (pages.number() === 1) {
            <p data-testid="no-attempts">No attempt is on record.</p>
          }
          @if (list.next === null) {
            <p data-testid="the-end">
              This is the beginning of the ledger. An evaluation recorded before attempts were kept, or whose start could not be written, is not here
              and is not missing: it is among the <a routerLink="/findings/evaluations">recorded evaluations</a>.
            </p>
          }
          @if (pages.number() > 1 || list.next !== null) {
            <nav class="pager" aria-label="Pages">
              <button type="button" data-testid="previous" [disabled]="pages.number() === 1" (click)="ask(previous)">Newer</button>
              <span>Page {{ pages.number() }}</span>
              <button type="button" data-testid="next" [disabled]="list.next === null" (click)="ask(following)">Older</button>
            </nav>
          }
        } @else {
          <div class="alert" role="alert" data-testid="malformed">
            <strong>Unexpected response</strong>
            <p>The core answered in a form this console does not know, or that contradicts itself. This is not an empty list: conclude nothing from it.</p>
          </div>
        }
      } @else {
        <p data-testid="loading">Loading the attempts…</p>
      }
    </div>
  `,
})
export class AttemptsPage {
  protected readonly pages = new CursorPages();
  protected readonly page = pageResource<AttemptPage>(() => pageRequest(ATTEMPTS_URL, this.pages.cursor()));
  protected readonly reading = this.page.resource;
  protected readonly listing = computed(() => {
    const value = this.reading.hasValue() ? this.reading.value() : null;
    return isAttemptPage(value) ? value : null;
  });
  protected readonly expired = computed(() => listingMoved(this.page.error(), this.pages.cursor()) === 'expired');
  protected readonly errors = GOVERNANCE_ERRORS;
  protected readonly noTrace = NO_TRACE;
  protected readonly noOutcome = NO_OUTCOME;
  protected readonly show = visible;
  protected readonly known = isKnownState;
  protected readonly state = (value: string) => textOf(ATTEMPT_TEXT, value);

  /** Said by a region that is always there. Errors are alerts of their own. */
  protected readonly announcement = computed(() => {
    if (this.page.error()) {
      return '';
    }
    if (!this.reading.hasValue()) {
      return 'Loading the attempts';
    }
    const list = this.listing();
    if (list === null) {
      return '';
    }
    const [n, not] = [list.attempts.length, list.attempts.filter((a) => a.state !== 'RECORDED').length];
    return n === 0
      ? list.next === null ? 'No attempt' : 'No attempt in this part of the ledger, there may be older ones'
      : `Page ${this.pages.number()}: ${n} ${n === 1 ? 'attempt' : 'attempts'}, ${not} without a recorded evaluation`;
  });

  /** Always there: the button that was pressed goes away with the old rows, and the focus must not go with it. */
  private readonly results = viewChild.required<ElementRef<HTMLElement>>('results');
  protected readonly following = () => {
    const list = this.listing();
    if (list !== null && list.next !== null) {
      this.pages.following(list.next, list.attempts.length);
    }
  };
  protected readonly previous = () => this.pages.previous();
  protected readonly restart = () => this.pages.restart();
  protected readonly again = () => this.page.retry();

  /** What is new is on the first page. */
  protected readAgain(): void {
    this.restart();
    this.again();
  }

  protected ask(change: () => void): void {
    this.results().nativeElement.focus();
    change();
  }
}
