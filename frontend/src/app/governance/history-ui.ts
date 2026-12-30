import { ChangeDetectionStrategy, Component, WritableSignal, computed, input, linkedSignal, output } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';
import { visible } from '../access/access-text';
import { pageResource } from '../auth/api-access';
import { textOf } from './governance-text';
import { ATTEMPTS_URL, isAttemptPage, pageRequest } from './history-api';
import { AttemptPage } from './history.models';
import { ATTEMPT_TEXT, NO_OUTCOME, NO_TRACE, attemptReason, isKnownState } from './history-text';

/** Where a page begins: the cursor, how many rows came before, and the number of the last of them if they have one. */
interface Place {
  readonly cursor: string;
  readonly before: number;
  readonly last: number | null;
}

/**
 * The pages of a list read with cursors, up to the one shown. The cursors are not in the address: they expire. `about` is
 * what the list is of: another one starts from the first page.
 */
export class CursorPages {
  private readonly pages: WritableSignal<readonly Place[]>;

  constructor(about: () => unknown = () => null) {
    this.pages = linkedSignal<unknown, readonly Place[]>({ source: about, computation: () => [] });
  }

  readonly cursor = () => this.pages().at(-1)?.cursor ?? null;
  readonly before = () => this.pages().at(-1)?.before ?? 0;
  readonly last = () => this.pages().at(-1)?.last ?? null;
  readonly number = () => this.pages().length + 1;

  following(cursor: string, shown: number, last: number | null = null): void {
    this.pages.set([...this.pages(), { cursor, before: this.before() + shown, last: last ?? this.last() }]);
  }

  previous(): void {
    this.pages.set(this.pages().slice(0, -1));
  }

  restart(): void {
    this.pages.set([]);
  }
}

/** The three views of the evaluations. They are links, and the current one says so. The button reads the current one again. */
@Component({
  selector: 'idv-evaluation-views',
  imports: [RouterLink, RouterLinkActive],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <nav class="tabs" aria-label="Evaluations">
      <a routerLink="/findings/evaluation" routerLinkActive="active" [routerLinkActiveOptions]="{ exact: true }" ariaCurrentWhenActive="page">Latest evaluation</a>
      <a routerLink="/findings/attempts" routerLinkActive="active" ariaCurrentWhenActive="page">Every attempt</a>
      <a routerLink="/findings/evaluations" routerLinkActive="active" [routerLinkActiveOptions]="{ exact: true }" ariaCurrentWhenActive="page">Recorded evaluations</a>
    </nav>
    <p><button type="button" data-testid="read-again" (click)="again.emit()">Read again</button></p>
  `,
})
export class EvaluationViews {
  /** The link to the page that is already open reads nothing. */
  readonly again = output<void>();
}

/** Why an attempt recorded no evaluation: the meaning, and the code as the core wrote it. */
@Component({
  selector: 'idv-attempt-reason',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `{{ meaning() ?? '' }} <span class="code">{{ show(code()) }}</span>`,
})
export class AttemptReason {
  readonly code = input.required<string>();
  protected readonly meaning = computed(() => attemptReason(this.code()));
  protected readonly show = visible;
}

/**
 * How the attempt that began last ended, beside the latest evaluation: one that failed recorded no evaluation, so without
 * this the page would show the one before it as if nothing had happened.
 */
@Component({
  selector: 'idv-latest-attempt',
  imports: [AttemptReason, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="panel" aria-labelledby="latest-attempt-heading">
      <h3 id="latest-attempt-heading">Latest attempt</h3>
      @if (page.error() || malformed()) {
        <p class="notice" data-testid="attempt-unknown">
          <strong>How the latest attempt ended could not be read.</strong> It is not known whether an evaluation failed.
        </p>
      } @else if (reading.hasValue()) {
        @if (attempt(); as a) {
          <div [class.notice]="a.state !== 'RECORDED'" data-testid="latest-attempt" [attr.data-state]="a.state">
            <p>Began at {{ a.startedAt }}. <strong>{{ show(state(a.state)) }}</strong>{{ a.state === 'RECORDED' ? ', evaluation ' + a.evaluation : '' }}.</p>
            @if (a.reason; as code) {
              <p><idv-attempt-reason [code]="code" /></p>
            }
            @if (a.state === 'OUTCOME_NOT_RECORDED') {
              <p>{{ noOutcome }}</p>
            } @else if (!known(a.state)) {
              <p>This console does not know this state. Do not take it for a success.</p>
            } @else if (a.state !== 'RECORDED' && shown()) {
              <p>What follows is evaluation {{ shown() }}, which this attempt did not record.</p>
            }
            @if (newer()) {
              <p data-testid="newer">It was recorded after this page was read. Read again to see it.</p>
            } @else if (older()) {
              <p data-testid="other-attempt">Evaluation {{ shown() }}, shown here, was recorded later, by an attempt that began earlier or whose start is not on record.</p>
            }
          </div>
        } @else {
          <p data-testid="no-attempt">
            {{ reading.value().next === null ? 'No attempt is on record. An evaluation recorded before attempts were kept has none.' : 'The latest part of the ledger holds no attempt. There may be older ones.' }}
          </p>
        }
      } @else {
        <p data-testid="loading-attempt">Loading the latest attempt…</p>
      }
      <p class="hint">{{ noTrace }} <a routerLink="/findings/attempts">Every attempt</a></p>
    </section>
  `,
})
export class LatestAttempt {
  /** The number of the evaluation that the page shows. null: it says that there has never been one. undefined: it could not be read. */
  readonly shown = input.required<number | null | undefined>();
  protected readonly page = pageResource<AttemptPage>(() => pageRequest(ATTEMPTS_URL, null, 1));
  protected readonly reading = this.page.resource;
  protected readonly malformed = computed(() => this.reading.hasValue() && !isAttemptPage(this.reading.value(), 1));
  protected readonly attempt = computed(() => (this.reading.hasValue() && !this.malformed() ? (this.reading.value().attempts[0] ?? null) : null));
  private readonly distance = computed(() => {
    const [recorded, shown] = [this.attempt()?.evaluation ?? null, this.shown()];
    return recorded === null || shown === undefined ? 0 : recorded - (shown ?? 0);
  });
  protected readonly newer = computed(() => this.distance() > 0);
  protected readonly older = computed(() => this.distance() < 0);
  protected readonly state = (value: string) => textOf(ATTEMPT_TEXT, value);
  protected readonly known = isKnownState;
  protected readonly noTrace = NO_TRACE;
  protected readonly noOutcome = NO_OUTCOME;
  protected readonly show = visible;

  readAgain(): void {
    this.page.retry();
  }
}
