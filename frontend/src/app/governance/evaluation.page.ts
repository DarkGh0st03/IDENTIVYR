import { ChangeDetectionStrategy, Component, ElementRef, afterRenderEffect, computed, input, viewChild } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { pageResource } from '../auth/api-access';
import { ApiError } from '../identity/identity-ui';
import { queryKey } from '../identity/url-state';
import { LATEST_EVALUATION_URL, listingMoved } from './governance-api';
import { EvaluationDocument } from './governance.models';
import { CHANGE_COUNT_TEXT, OUTCOME_TEXT, evaluationContradictsItself, listingGap, relatedText, ruleText, textOf } from './governance-text';
import { EvaluationLine, GOVERNANCE_ERRORS, ObjectRefView, Reasons } from './governance-ui';
import { EVALUATIONS_URL, evaluationNumber, isPastEvaluationDocument, pageRequest } from './history-api';
import { PAST_ERRORS, PAST_TITLES } from './history-text';
import { CursorPages, EvaluationViews, LatestAttempt } from './history-ui';
import { RecordedEvents } from './recorded-events';

/**
 * One evaluation: which controls ran, on what, and everything they could not judge. The latest one, with how the latest
 * attempt ended; or the one whose number is in the address, with what it said of each finding (FR-103).
 */
@Component({
  selector: 'idv-evaluation-page',
  imports: [ApiError, EvaluationLine, EvaluationViews, LatestAttempt, ObjectRefView, Reasons, RecordedEvents, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>{{ past() ? 'Evaluation ' + (number() ?? '') : 'Latest evaluation' }}</h2>
    <idv-evaluation-views (again)="readAgain()" />
    <p class="visually-hidden" role="status" data-testid="announcement">{{ announcement() }}</p>
    <p><a routerLink="/findings">All open findings</a></p>
    @if (!past()) {
      <idv-latest-attempt [shown]="document.hasValue() ? (document.value().evaluation?.sequence ?? null) : undefined" />
    }
    <div #results tabindex="-1" role="region" [attr.aria-label]="past() ? 'Evaluation' : 'Latest evaluation'" data-testid="results">
    @if (past() && number() === null) {
      <div class="alert" role="alert" data-testid="invalid-number">
        <strong>Invalid number of an evaluation</strong>
        <p>It is a whole number from 1. Nothing was asked.</p>
      </div>
    } @else if (expired()) {
      <div class="notice" role="alert" data-testid="listing-moved">
        <strong>This listing expired</strong>
        <p>The findings of an evaluation can be read on for 10 minutes from their first page. Start again from there.</p>
        <button type="button" data-testid="first-page" (click)="turn(restart)">First page</button>
      </div>
    } @else if (page.error()) {
      <idv-api-error [error]="page.error()" [details]="past() ? pastErrors : errors" [titles]="past() ? pastTitles : {}" (retry)="ask(again)" />
    } @else if (malformed()) {
      <div class="alert" role="alert" data-testid="malformed">
        <strong>Unexpected response</strong>
        <p>The core answered in a form this console does not know, that contradicts itself, or with another evaluation. Conclude nothing from it.</p>
      </div>
    } @else if (document.hasValue()) {
      @let doc = document.value();
      @if (recorded(); as r) {
        @if (r.evaluation.latest) {
          <p data-testid="is-latest">When this page was read, this was the <a routerLink="/findings/evaluation">latest evaluation</a>.</p>
        } @else {
          <p class="notice" data-testid="not-latest">
            <strong>This is not the latest evaluation.</strong> It says what was found then, not what is true now. The
            <a routerLink="/findings/evaluation">latest</a> was {{ r.evaluation.latestSequence }} when this page was read.
          </p>
        }
      }
      <idv-evaluation-line [evaluation]="doc.evaluation" [doubtful]="doubtful(doc)" [past]="recorded() !== null && !recorded()!.evaluation.latest" />
      @if (doc.evaluation; as e) {
        <section class="panel" aria-labelledby="controls-heading">
          <h3 id="controls-heading">Controls</h3>
          <p class="hint">
            A control that is not evaluable is not compliant, even with no violation: it could not see. Where the declarations list every
            binding of a cluster, G03 counts an approval too, beside the binding it approves. So does G04 for a group whose members are listed in
            full, and G08.
          </p>
          @if (databases(doc)) {
            <p class="hint" data-testid="database-limits">
              G08 judges role memberships, and privileges on databases, schemas and relations. It does not see privileges on single columns, on
              functions or on types, default privileges, who owns an object, or the attributes of a role. SELECT given on every column of a table
              gives no finding.
            </p>
          }
          @if (entrusted(doc)) {
            <p class="hint" data-testid="midpoint-limits">
              G09 judges only the groups that the declarations entrust to a midPoint, and believes what midPoint says of itself. It compares two
              systems that were read at different moments: where midPoint changed in between, it says nothing until the next readings.
            </p>
          }
          @if (credentials(doc)) {
            <p class="hint" data-testid="credential-limits">
              G10 judges only the accounts of the sources and types that the declarations give a credential policy, and only what is read of them:
              not the strength of a password, not whether a PostgreSQL role has one, and nothing of a Kubernetes Secret. An account can be counted
              up to three times: for its own expiry, and for the expiry and the age of its password.
            </p>
          }
          <div class="table-scroll" tabindex="0" role="region" aria-label="Controls, scrollable">
            <table data-testid="controls">
              <thead>
                <tr>
                  <th scope="col">Rule</th>
                  <th scope="col">Source</th>
                  <th scope="col">Could it see?</th>
                  <th scope="col">Objects by outcome</th>
                </tr>
              </thead>
              <tbody>
                @for (c of doc.controls; track $index) {
                  <tr>
                    <td>{{ show(c.rule) }}: {{ ruleText(c.rule) }}</td>
                    <td>{{ show(c.source) }}</td>
                    <td>
                      @if (c.enabled === false) {
                        <strong>Switched off</strong> in the declarations: no longer evaluated
                      } @else if (c.evaluable) {
                        Yes
                      } @else {
                        <strong>Not evaluable</strong>
                        @if (c.finding; as id) {
                          · <a [routerLink]="['/findings/detail']" [queryParams]="{ id }">why</a>
                        }
                      }
                    </td>
                    <td>
                      @for (o of entries(c.outcomes); track o[0]) {
                        <span class="tag">{{ text(texts.outcome, o[0]) }}: {{ o[1] }}</span>&ngsp;
                      } @empty {
                        No object
                      }
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        </section>

        <section class="panel" aria-labelledby="blind-heading">
          <h3 id="blind-heading">Objects that could not be evaluated</h3>
          @if (gap(doc); as g) {
            <p [class]="g.complete ? 'hint' : 'notice'" [attr.data-testid]="g.complete ? 'folded' : 'incomplete'">{{ g.text }}</p>
          }
          @if (doc.notEvaluable.length > 0) {
            <div class="table-scroll" tabindex="0" role="region" aria-label="Objects not evaluated, scrollable">
              <table data-testid="not-evaluable">
                <thead>
                  <tr>
                    <th scope="col">Rule</th>
                    <th scope="col">Object</th>
                    <th scope="col">Why</th>
                  </tr>
                </thead>
                <tbody>
                  @for (n of doc.notEvaluable; track $index) {
                    <tr>
                      <td>{{ n.rule }}</td>
                      <td>
                        <idv-object-ref [ref]="n.object" />
                        @if (n.related; as group) {
                          <div class="related">{{ relatedText(n.object, group) }} <idv-object-ref [ref]="group" /></div>
                        }
                        @if (n.count; as count) {
                          <div class="related" data-testid="stands-for">
                            and {{ count - 1 }} more of this source, with the same type and the same reasons: only the first is named.
                          </div>
                        }
                      </td>
                      <td><idv-reasons [reasons]="n.reasons" /></td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          } @else if (e.objectsNotEvaluable === 0) {
            <p data-testid="none-blind">None.</p>
          }
        </section>

        <section class="panel" aria-labelledby="basis-heading">
          <h3 id="basis-heading">What it was based on</h3>
          @if (e.runsInProgress.length > 0) {
            <p class="notice" data-testid="in-progress">
              A discovery was running at that moment, and its data were not used:
              @for (r of e.runsInProgress; track r.runId) {
                {{ show(r.source) }} ({{ show(r.status) }}){{ $last ? '.' : ', ' }}
              }
            </p>
          }
          <dl class="facts" data-testid="basis">
            <dt>Recorded at</dt>
            <dd>{{ e.recordedAt }}</dd>
            <dt>Rules</dt>
            <dd>{{ show(e.rulesVersion) }}</dd>
            <dt>Declarations</dt>
            <dd>{{ show(e.declarations.id) }}, version {{ e.declarations.version }} <span class="digest">{{ e.declarations.digest }}</span></dd>
            <dt>Findings by change, blind controls and withdrawn approvals included</dt>
            <dd>
              @for (c of entries(e.changes); track c[0]) {
                <span class="tag">{{ text(texts.change, c[0]) }}: {{ c[1] }}</span>&ngsp;
              } @empty {
                None
              }
            </dd>
            @for (s of entries(e.epochs); track s[0]) {
              <dt>Epoch of {{ show(s[0]) }}</dt>
              <dd class="digest">{{ s[1] }}</dd>
            }
            <dt>Evaluation</dt>
            <dd class="digest">{{ e.id }}</dd>
            <dt>Ledger event</dt>
            <dd class="digest">{{ e.ledgerEventId }}</dd>
          </dl>
        </section>

        <section #events class="panel" aria-labelledby="events-heading" [attr.tabindex]="past() ? -1 : null" data-testid="events-section">
          <h3 id="events-heading">What it said of each finding</h3>
          @if (recorded(); as r) {
            <idv-recorded-events [events]="r.events" [before]="pages.before()" [total]="r.evaluation.events" />
            @if (pages.number() > 1 || r.next !== null) {
              <nav class="pager" aria-label="Pages of findings">
                <button type="button" data-testid="previous" [disabled]="pages.number() === 1" (click)="turn(previous)">Previous</button>
                <span>Page {{ pages.number() }}</span>
                <button type="button" data-testid="next" [disabled]="r.next === null" (click)="turn(following)">Next</button>
              </nav>
            }
          } @else {
            <p><a [routerLink]="['/findings/evaluations', e.sequence]" data-testid="to-events">The findings of evaluation {{ e.sequence }}, as it recorded them</a></p>
          }
        </section>
      }
    } @else {
      <p data-testid="loading">{{ past() ? 'Loading the evaluation…' : 'Loading the latest evaluation…' }}</p>
    }
    </div>
  `,
})
export class EvaluationPage {
  /** From the address. Absent: the latest evaluation. */
  readonly sequence = input<string | undefined, unknown>(undefined, { transform: queryKey });
  protected readonly past = computed(() => this.sequence() !== undefined);
  protected readonly number = computed(() => evaluationNumber(this.sequence()));
  protected readonly pages = new CursorPages(() => this.sequence());

  protected readonly page = pageResource<EvaluationDocument>(() => {
    if (!this.past()) {
      return LATEST_EVALUATION_URL;
    }
    const number = this.number();
    return number === null ? undefined : pageRequest(`${EVALUATIONS_URL}/${number}`, this.pages.cursor());
  });
  protected readonly document = this.page.resource;
  /** The answer about the evaluation in the address, or null. */
  protected readonly recorded = computed(() => {
    const [number, value] = [this.number(), this.document.hasValue() ? this.document.value() : null];
    return number !== null && isPastEvaluationDocument(value, number, this.pages.before()) ? value : null;
  });
  protected readonly malformed = computed(() => this.past() && this.document.hasValue() && this.recorded() === null);
  protected readonly expired = computed(() => listingMoved(this.page.error(), this.pages.cursor()) === 'expired');
  protected readonly pastErrors = PAST_ERRORS;
  protected readonly pastTitles = PAST_TITLES;

  /** Always there: the button that was pressed goes away with the old rows, and the focus must not go with it. */
  private readonly results = viewChild.required<ElementRef<HTMLElement>>('results');
  protected readonly following = () => {
    const document = this.recorded();
    if (document !== null && document.next !== null) {
      this.pages.following(document.next, document.events.length);
    }
  };
  protected readonly previous = () => this.pages.previous();
  protected readonly restart = () => this.pages.restart();
  protected readonly again = () => this.page.retry();

  private readonly attempt = viewChild(LatestAttempt);
  /** The latest attempt with the evaluation: one of the two alone could contradict the other. */
  protected readAgain(): void {
    this.restart();
    this.again();
    this.attempt()?.readAgain();
  }

  /** Said by a region that is always there. Errors are alerts of their own. */
  protected readonly announcement = computed(() => {
    if (this.page.error() || this.malformed()) {
      return '';
    }
    if (this.document.isLoading()) {
      return 'Loading the evaluation';
    }
    if (!this.document.hasValue()) {
      return '';
    }
    const evaluation = this.document.value().evaluation;
    return evaluation === null ? 'Never evaluated' : `Evaluation ${evaluation.sequence} shown`;
  });

  protected ask(change: () => void): void {
    this.results().nativeElement.focus();
    change();
  }

  private readonly events = viewChild<ElementRef<HTMLElement>>('events');
  private turning = false;

  constructor() {
    // The findings are at the end of the page: whoever asked for more of them must not cross the controls again.
    afterRenderEffect(() => {
      const events = this.events()?.nativeElement;
      if (this.recorded() !== null && events !== undefined && this.turning) {
        this.turning = false;
        if (document.activeElement === this.results().nativeElement) {
          // By its top: focus() alone cuts the heading of a section that is higher than the screen.
          events.focus({ preventScroll: true });
          events.scrollIntoView?.();
        }
      }
    });
  }

  /** Another page of findings. The focus waits on the whole answer, and goes to the findings when they are there. */
  protected turn(change: () => void): void {
    this.ask(change);
    this.turning = true;
  }

  protected readonly errors = GOVERNANCE_ERRORS;
  protected readonly show = visible;
  protected readonly text = textOf;
  protected readonly ruleText = ruleText;
  protected readonly relatedText = relatedText;
  protected readonly gap = listingGap;
  protected readonly databases = (d: EvaluationDocument) => d.controls.some((c) => c.rule === 'G08');
  protected readonly entrusted = (d: EvaluationDocument) => d.controls.some((c) => c.rule === 'G09');
  protected readonly credentials = (d: EvaluationDocument) => d.controls.some((c) => c.rule === 'G10');
  protected readonly doubtful = evaluationContradictsItself;
  protected readonly texts = { outcome: OUTCOME_TEXT, change: CHANGE_COUNT_TEXT };

  protected entries<T>(map: Record<string, T>): [string, T][] {
    return Object.entries(map);
  }
}
