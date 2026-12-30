import { ChangeDetectionStrategy, Component, ElementRef, computed, viewChild } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { pageResource } from '../auth/api-access';
import { ApiError } from '../identity/identity-ui';
import { listingMoved } from './governance-api';
import { GOVERNANCE_ERRORS } from './governance-ui';
import { EVALUATIONS_URL, isEvaluationPage, pageRequest } from './history-api';
import { EvaluationPageDocument } from './history.models';
import { pastBlindSpots } from './history-text';
import { CursorPages, EvaluationViews } from './history-ui';

/** The recorded evaluations, newest first, each with how much it could not judge (FR-103, UIR-012). */
@Component({
  selector: 'idv-evaluations-page',
  imports: [ApiError, EvaluationViews, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>Recorded evaluations</h2>
    <idv-evaluation-views (again)="readAgain()" />
    <p class="hint">
      What each evaluation said at its time. One that was refused, or failed, recorded nothing of this kind: it is among the
      <a routerLink="/findings/attempts">attempts</a>.
    </p>
    <p class="visually-hidden" role="status" data-testid="announcement">{{ announcement() }}</p>
    <div #results tabindex="-1" role="region" aria-label="Evaluations" data-testid="results">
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
          @if (list.latestSequence === null) {
            <div class="notice" data-testid="never-evaluated">
              <strong>Never evaluated</strong>
              <p>No evaluation was ever recorded. Nothing is known about compliance: this does not mean that there are no problems.</p>
            </div>
          } @else {
            <p data-testid="result-count">
              {{ list.evaluations.length }} {{ list.evaluations.length === 1 ? 'evaluation' : 'evaluations' }} on page {{ pages.number() }}, newest first. When
              this page was read, the latest was {{ list.latestSequence }}.
            </p>
            <div class="table-scroll" tabindex="0" role="region" aria-label="Recorded evaluations, scrollable">
              <table class="many-columns" data-testid="evaluations">
                <thead>
                  <tr>
                    <th scope="col">Evaluation</th>
                    <th scope="col">Evaluated at (UTC)</th>
                    <th scope="col">Open findings, and what it could not judge</th>
                    <th scope="col">Rules and declarations</th>
                  </tr>
                </thead>
                <tbody>
                  @for (e of list.evaluations; track e.sequence) {
                    @let unseen = blindSpots(e);
                    <tr>
                      <td>
                        @if (e.readable) {
                          <a [routerLink]="['/findings/evaluations', e.sequence]">{{ e.sequence }}</a>
                        } @else {
                          {{ e.sequence }}
                        }
                        @if (e.latest) {
                          &ngsp;<span class="tag">Latest</span>
                        }
                      </td>
                      <td>{{ e.evaluatedAt }}</td>
                      <td>
                        {{ e.openFindings }} open.
                        <span [class.notice]="unseen.blind">{{ unseen.text }}</span>
                      </td>
                      <td>
                        Rules {{ show(e.rulesVersion) }}<br />{{ show(e.declarations.id) }}, version {{ e.declarations.version }}
                        <span class="digest">{{ show(e.declarations.digest) }}</span>
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
            @if (list.next === null) {
              <p data-testid="the-end">There is no older one.</p>
            }
            @if (pages.number() > 1 || list.next !== null) {
              <nav class="pager" aria-label="Pages">
                <button type="button" data-testid="previous" [disabled]="pages.number() === 1" (click)="ask(previous)">Newer</button>
                <span>Page {{ pages.number() }}</span>
                <button type="button" data-testid="next" [disabled]="list.next === null" (click)="ask(following)">Older</button>
              </nav>
            }
          }
        } @else {
          <div class="alert" role="alert" data-testid="malformed">
            <strong>Unexpected response</strong>
            <p>The core answered in a form this console does not know, or that contradicts itself. This is not an empty list: conclude nothing from it.</p>
          </div>
        }
      } @else {
        <p data-testid="loading">Loading the evaluations…</p>
      }
    </div>
  `,
})
export class EvaluationsPage {
  protected readonly pages = new CursorPages();
  protected readonly page = pageResource<EvaluationPageDocument>(() => pageRequest(EVALUATIONS_URL, this.pages.cursor()));
  protected readonly reading = this.page.resource;
  protected readonly listing = computed(() => {
    const value = this.reading.hasValue() ? this.reading.value() : null;
    return isEvaluationPage(value, this.pages.last()) ? value : null;
  });
  protected readonly expired = computed(() => listingMoved(this.page.error(), this.pages.cursor()) === 'expired');
  protected readonly errors = GOVERNANCE_ERRORS;
  protected readonly show = visible;
  protected readonly blindSpots = pastBlindSpots;

  /** Said by a region that is always there. Errors are alerts of their own. */
  protected readonly announcement = computed(() => {
    if (this.page.error()) {
      return '';
    }
    if (!this.reading.hasValue()) {
      return 'Loading the evaluations';
    }
    const list = this.listing();
    if (list === null) {
      return '';
    }
    const n = list.evaluations.length;
    return list.latestSequence === null ? 'Never evaluated' : `Page ${this.pages.number()}: ${n} ${n === 1 ? 'evaluation' : 'evaluations'}`;
  });

  /** Always there: the button that was pressed goes away with the old rows, and the focus must not go with it. */
  private readonly results = viewChild.required<ElementRef<HTMLElement>>('results');
  protected readonly following = () => {
    const list = this.listing();
    if (list !== null && list.next !== null) {
      this.pages.following(list.next, list.evaluations.length, list.evaluations.at(-1)?.sequence);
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
