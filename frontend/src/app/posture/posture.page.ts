import { HttpErrorResponse } from '@angular/common/http';
import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { ApiAccess, pageResource } from '../auth/api-access';
import { LATEST_EVALUATION_URL, RULES } from '../governance/governance-api';
import { blindSpots, evaluationContradictsItself, isBlind, ruleText } from '../governance/governance-text';
import { EvaluationLine, GOVERNANCE_ERRORS } from '../governance/governance-ui';
import { ApiProblem, PROJECTION_SOURCES_URL } from '../identity/identity-api';
import { ApiError } from '../identity/identity-ui';
import { REMEDIATIONS_URL, isRemediationList } from '../remediation/remediation-api';
import {
  Count,
  MOST_CORRECTIONS,
  MOST_UNKNOWN,
  between,
  blindControls,
  byStanding,
  coverageOf,
  isEvaluationDocument,
  isFindingPage,
  isSourcesDocument,
  openFindingsRequest,
  sinceEvaluation,
  spanText,
  tally,
  together,
  unknownRules,
  usable,
} from './posture';

const SOURCES_ERRORS: Partial<Record<ApiProblem, string>> = {
  unavailable: 'The state of the sources, or the ledger that records this reading, is not available. How old the data are is not known.',
};
const CORRECTIONS_ERRORS: Partial<Record<ApiProblem, string>> = {
  unavailable: 'The history of the corrections, or the ledger that records this reading, is not available. Nothing was concluded.',
};

const PROBLEMS = {
  unasked: 'The answers have findings that were not asked for.',
  disagrees: 'What the answers list and what their evaluation counts do not agree.',
  apart: 'The answers about the single rules do not come from the same evaluation: one may have been recorded in between. Read again.',
} as const;

/** An answer that arrived and cannot be read: its part of the page has no numbers. */
@Component({
  selector: 'idv-unknown-format',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="alert" role="alert" data-testid="unknown-format">
      <strong>Unexpected response</strong>
      <p>The core answered in a form this console does not know. {{ unknown() }}</p>
    </div>
  `,
})
export class UnknownFormat {
  readonly unknown = input.required<string>();
}

/**
 * The posture page (UIR-001): what is wrong, what is not known, what is being corrected and how old the data are. Four
 * parts, each with its own reading, the findings with one for each rule: one that fails says so and leaves the others. No score, no percentage and
 * no overall judgement (ADR-051): every number is of things the core lists, and leads to them.
 */
@Component({
  selector: 'idv-posture-page',
  imports: [ApiError, EvaluationLine, RouterLink, UnknownFormat],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 #top tabindex="-1">Posture</h2>
    <p class="hint">
      What is wrong, what could not be seen, what is being corrected, and how old the data are. There is no score. Read the findings together
      with what could not be evaluated.
    </p>
    <p class="visually-hidden" role="status" data-testid="announcement">{{ announcement() }}</p>
    @if (access.refusal(); as refusal) {
      <idv-api-error [error]="refusal" (retry)="top.focus(); access.clear()" />
    } @else {
      <p><button type="button" data-testid="read-again" (click)="readAgain()">Read again</button></p>
      @if (apart()) {
        <div class="notice" data-testid="apart">
          <strong>Two different evaluations</strong>
          <p>
            The findings and what could not be evaluated do not come from the same evaluation: one may have been recorded in between. They are
            not put together. Read again.
          </p>
        </div>
      }
      <div class="posture">
        <section class="panel" aria-labelledby="findings-heading" data-testid="part-findings">
          <h3 id="findings-heading" #findingsHeading tabindex="-1">What is wrong: open findings</h3>
          @if (!findingsSettled()) {
            <p data-testid="loading">Loading the findings…</p>
          } @else {
            @if (unread().length > 0) {
              @if (found() !== null) {
                <p class="notice" data-testid="unread-rules">
                  The findings of {{ unread().join(', ') }} could not be read: their number is not known. The other rules have theirs.
                </p>
              }
              @if (findingsError(); as error) {
                <idv-api-error [error]="error" [details]="errors.governance" (retry)="findingsHeading.focus(); readFindingsAgain()" />
              } @else {
                <idv-unknown-format unknown="It is not known which findings there are." />
              }
            }
            @if (problem(); as why) {
              <div class="alert" role="alert" data-testid="not-countable">
                <strong>The findings cannot be counted</strong>
                <p>
                  {{ problems[why] }} Conclude nothing from it.
                  <a routerLink="/findings">The list of the findings</a>
                </p>
              </div>
            }
          }
          @if (counted(); as doc) {
            <idv-evaluation-line [evaluation]="doc.evaluation" />
            @if (doc.evaluation; as e) {
              <p data-testid="total">
                @if (e.openFindings === 0) {
                  No open finding among what could be evaluated. {{ blind(e) ? 'What could not be evaluated is not counted here.' : '' }}
                } @else {
                  <a routerLink="/findings"><strong>{{ e.openFindings }}</strong> open</a> in all, blind controls and findings with an exception
                  included.
                }
              </p>
              @if (cut().length > 0) {
                <p class="notice" data-testid="partial">
                  {{ cut().join(', ') }}: more findings are open than one answer holds, and the most severe were read. The number is the least there
                  can be.
                </p>
              }
              @if (doc.others === null) {
                <p class="notice" data-testid="maybe-unnamed">
                  Not every finding was read here: others can be open, also of a rule that this console does not know. They are in the
                  <a routerLink="/findings">list of the findings</a>.
                </p>
              } @else if (doc.others > 0) {
                <p class="notice" data-testid="unnamed">
                  {{ doc.others }} of them were in no answer about these rules: they may have a rule this console does not know. They are only in the
                  <a routerLink="/findings">list of the findings</a>.
                </p>
              }
              <div class="table-scroll" tabindex="0" role="region" aria-label="Open findings by rule, scrollable">
                <table data-testid="by-rule">
                  <thead>
                    <tr>
                      <th scope="col">Rule</th>
                      <th scope="col">Open</th>
                      <th scope="col">High</th>
                    </tr>
                  </thead>
                  <tbody>
                    @for (r of rules(); track r.rule) {
                      <tr [attr.data-rule]="r.rule">
                        <th scope="row">
                          {{ r.rule }}: {{ ruleText(r.rule) }}&ngsp;
                          <span class="sight" data-testid="sight">{{ r.sight }}</span>
                        </th>
                        <td>
                          <a routerLink="/findings" [queryParams]="{ rule: r.rule }" [attr.aria-label]="r.rule + ', open: ' + findingNumber(r, r.open)">{{
                            findingNumber(r, r.open)
                          }}</a>
                        </td>
                        <td>
                          <a
                            routerLink="/findings"
                            [queryParams]="{ rule: r.rule, severity: 'HIGH' }"
                            [attr.aria-label]="r.rule + ', open with high severity: ' + findingNumber(r, r.high)"
                            >{{ findingNumber(r, r.high) }}</a
                          >
                        </td>
                      </tr>
                    }
                  </tbody>
                </table>
              </div>
            }
          }
        </section>

        <section class="panel" aria-labelledby="coverage-heading" data-testid="part-coverage">
          <h3 id="coverage-heading" #coverageHeading tabindex="-1">What is not known: not evaluated</h3>
          @if (evaluation.error(); as error) {
            <idv-api-error [error]="error" [details]="errors.governance" (retry)="coverageHeading.focus(); evaluation.retry()" />
          } @else if (latest(); as doc) {
            <idv-evaluation-line [evaluation]="doc.evaluation" [doubtful]="doubtful(doc)" />
            @if (evaluatedBefore(); as time) {
              <p data-testid="evaluation-age">It was made {{ time }} before the sources below were read.</p>
            }
            @if (judged(); as e) {
              <dl class="facts" data-testid="not-seen">
                <dt>Controls not evaluable</dt>
                <dd>
                  <a routerLink="/findings/evaluation"><strong>{{ e.controlsNotEvaluable }}</strong> of {{ e.controls }} controls</a>
                </dd>
                @if (e.controlsDisabled) {
                  <dt>Of these, switched off</dt>
                  <dd data-testid="switched-off">
                    <a routerLink="/findings/evaluation"><strong>{{ e.controlsDisabled }}</strong> in the declarations</a>
                  </dd>
                }
                <dt>Objects not judged</dt>
                <dd>
                  <a routerLink="/findings/evaluation"><strong>{{ e.objectsNotEvaluable }}</strong> {{ e.objectsNotEvaluable === 1 ? 'object' : 'objects' }}</a>
                </dd>
              </dl>
              @if (unseen().length > 0) {
                <div class="table-scroll" tabindex="0" role="region" aria-label="Controls not evaluable, scrollable">
                  <table data-testid="blind-controls">
                    <thead>
                      <tr>
                        <th scope="col">Control</th>
                        <th scope="col">Source</th>
                        <th scope="col">Objects not judged</th>
                        <th scope="col">Why</th>
                      </tr>
                    </thead>
                    <tbody>
                      @for (c of unseen(); track $index) {
                        <tr>
                          <th scope="row">{{ show(c.rule) }}: {{ ruleText(c.rule) }}</th>
                          <td>{{ show(c.source) }}</td>
                          <td>{{ c.objects }}</td>
                          <td>
                            @if (c.switchedOff) {
                              Switched off
                            } @else if (c.finding) {
                              <a [routerLink]="['/findings/detail']" [queryParams]="{ id: c.finding }" [attr.aria-label]="'Finding: why ' + show(c.rule) + ' is not evaluable on ' + show(c.source)"
                                >Finding</a
                              >
                            } @else {
                              Not reported
                            }
                          </td>
                        </tr>
                      }
                    </tbody>
                  </table>
                </div>
              }
            }
          } @else if (evaluation.resource.hasValue()) {
            <idv-unknown-format unknown="It is not known what could not be evaluated." />
          } @else {
            <p data-testid="loading">Loading the latest evaluation…</p>
          }
        </section>
      </div>

      <section class="panel" aria-labelledby="ages-heading" data-testid="part-sources">
        <h3 id="ages-heading" #agesHeading tabindex="-1">How old the data are: sources</h3>
        @if (sources.error(); as error) {
          <idv-api-error [error]="error" [details]="errors.sources" (retry)="agesHeading.focus(); sources.retry()" />
        } @else if (sourceList(); as doc) {
          <p class="evaluation-line">State at {{ doc.context.evaluatedAt }}</p>
          @if (doc.sources.length === 0) {
            <p class="notice" data-testid="no-source">No source is configured: nothing is observed.</p>
          } @else {
            <div class="table-scroll" tabindex="0" role="region" aria-label="Sources, scrollable">
              <table data-testid="ages">
                <thead>
                  <tr>
                    <th scope="col">Source</th>
                    <th scope="col">Age of the data</th>
                    <th scope="col">Latest complete run</th>
                    <th scope="col">Health</th>
                    <th scope="col">In the latest evaluation</th>
                  </tr>
                </thead>
                <tbody>
                  @for (s of ages(); track s.source) {
                    <tr>
                      <th scope="row">
                        <a [routerLink]="['/sources', s.source]">{{ show(s.source) }}</a>
                        @if (!s.configured) {
                          &ngsp;<br />No longer configured
                        }
                      </th>
                      <td><strong>{{ s.freshness }}</strong><br />{{ s.age }}</td>
                      <td>{{ s.complete }}</td>
                      <td>{{ s.health }}</td>
                      <td>{{ s.since }}</td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          }
        } @else if (sources.resource.hasValue()) {
          <idv-unknown-format unknown="It is not known how old the data are." />
        } @else {
          <p data-testid="loading">Loading the sources…</p>
        }
      </section>

      <section class="panel" aria-labelledby="corrections-heading" data-testid="part-corrections">
        <h3 id="corrections-heading" #correctionsHeading tabindex="-1">What is being corrected</h3>
        @if (notOffered()) {
          <p class="notice" data-testid="not-offered">
            This core does not offer corrections: they are not enabled. Any that was proposed before is neither shown nor followed. This says
            nothing about the findings.
          </p>
        } @else if (corrections.error(); as error) {
          <idv-api-error [error]="error" [details]="errors.corrections" [titles]="titles" (retry)="correctionsHeading.focus(); corrections.retry()" />
        } @else if (correctionList(); as list) {
          @if (list.length === 0) {
            <p data-testid="no-correction">No correction was proposed. This says nothing about the findings.</p>
          } @else {
            <p>
              Each number opens its corrections. <a routerLink="/corrections">All of them, newest first</a>
            </p>
            @if (list.length >= mostCorrections) {
              <p class="notice" data-testid="older-corrections">
                Only the latest {{ list.length }} were read. Older ones are not counted: the numbers are the least there can be.
              </p>
            }
            <ul class="standings" data-testid="standings">
              @for (g of groups(); track g.standing.title) {
                <li>
                  <details>
                    <summary>
                      <span aria-hidden="true">{{ g.standing.symbol }}</span>&ngsp;<strong>{{ number({ number: g.corrections.length, exact: list.length < mostCorrections }) }}</strong>&ngsp;<span
                        >{{ g.standing.title }}</span
                      >
                    </summary>
                    <ul>
                      @for (r of g.corrections; track r.operation) {
                        <li>
                          <a [routerLink]="['/corrections/detail']" [queryParams]="{ id: r.operation }"
                            ><bdi class="ref-id">{{ show(r.namespace) }}/{{ show(r.binding) }}</bdi></a
                          >&ngsp;<span>in {{ show(r.source) }}, proposed {{ r.proposedAt }}</span>
                        </li>
                      }
                    </ul>
                  </details>
                </li>
              }
            </ul>
          }
        } @else if (corrections.resource.hasValue()) {
          <idv-unknown-format unknown="It is not known which corrections there are." />
        } @else {
          <p data-testid="loading">Loading the corrections…</p>
        }
      </section>
    }
  `,
})
export class PosturePage {
  protected readonly access = inject(ApiAccess);
  private readonly findings = RULES.map((rule) => ({ rule, ...pageResource<unknown>(() => openFindingsRequest(rule)) }));
  protected readonly evaluation = pageResource<unknown>(() => LATEST_EVALUATION_URL);
  protected readonly latest = computed(() => this.understood(this.evaluation.resource, isEvaluationDocument));
  /** Rules of a later core. Which they are is known only from the evaluation, so their questions wait for it. */
  private readonly unknown = computed(() => unknownRules(this.latest()).slice(0, MOST_UNKNOWN), { equal: (a, b) => a.join() === b.join() });
  private readonly laterFindings = Array.from({ length: MOST_UNKNOWN }, (_, i) =>
    pageResource<unknown>(() => (this.unknown().length > i ? openFindingsRequest(this.unknown()[i]) : undefined)),
  );
  private readonly asked = computed(() => [...this.findings, ...this.unknown().map((rule, i) => ({ rule, ...this.laterFindings[i] }))]);
  protected readonly sources = pageResource<unknown>(() => PROJECTION_SOURCES_URL);
  protected readonly corrections = pageResource<unknown>(() => REMEDIATIONS_URL);
  private readonly readings = [...this.findings, ...this.laterFindings, this.evaluation, this.sources, this.corrections];

  protected readonly errors = { governance: GOVERNANCE_ERRORS, sources: SOURCES_ERRORS, corrections: CORRECTIONS_ERRORS };
  protected readonly titles: Partial<Record<ApiProblem, string>> = {
    unavailable: 'Corrections cannot be read now (503)',
  };
  protected readonly mostCorrections = MOST_CORRECTIONS;
  protected readonly show = visible;
  protected readonly ruleText = ruleText;
  protected readonly blind = isBlind;
  protected readonly doubtful = evaluationContradictsItself;

  /** The answers, only in a form the page can count. null: not there, or not understood. */
  private readonly rulePages = computed(() => this.asked().map((f) => ({ rule: f.rule, page: this.understood(f.resource, isFindingPage) })));
  protected readonly findingsSettled = computed(
    () => (this.evaluation.error() || this.evaluation.resource.hasValue()) && this.asked().every((f) => f.error() || f.resource.hasValue()),
  );
  protected readonly unread = computed(() => this.rulePages().filter((r) => r.page === null).map((r) => r.rule));
  protected readonly findingsError = computed(() => this.asked().map((f) => f.error()).find(Boolean));
  /** Only when every rule has its answer or its failure: a part of them must not look like all. null: none was read. */
  protected readonly found = computed(() => (this.findingsSettled() ? tally(this.rulePages()) : null));
  protected readonly counted = computed(() => {
    const found = this.found();
    return found?.problem === null ? found : null;
  });
  protected readonly cut = computed(() => (this.counted()?.rules ?? []).filter((r) => r.read && !r.open.exact).map((r) => r.rule));
  protected readonly sourceList = computed(() => this.understood(this.sources.resource, isSourcesDocument));
  protected readonly correctionList = computed(() => this.understood(this.corrections.resource, isRemediationList)?.remediations ?? null);

  /** Corrections are off unless somebody enabled them: the answer is 404, and that is an answer, not a failed reading. */
  protected readonly notOffered = computed(() => {
    const error = this.corrections.error();
    return error instanceof HttpErrorResponse && error.status === 404;
  });

  protected readonly problem = computed(() => this.found()?.problem ?? null);
  protected readonly problems = PROBLEMS;
  /** Both are there, and they speak of different evaluations. */
  protected readonly apart = computed(() => {
    const [page, doc] = [this.counted(), this.latest()];
    return page !== null && doc !== null && !together(page.evaluation, doc.evaluation);
  });
  protected readonly judged = computed(() => {
    const doc = this.latest();
    return usable(doc) ? doc.evaluation : null;
  });
  protected readonly unseen = computed(() => blindControls(this.latest()!));

  /** The findings of each rule beside what that rule could not see, only if both are of the same evaluation. */
  protected readonly rules = computed(() => {
    const doc = this.latest();
    const seen = usable(doc) && !this.apart() ? doc : null;
    return this.counted()!.rules.map((r) => ({ ...r, sight: this.sight(r.rule, seen) }));
  });

  /** Between two times of the core, so only if it gave both. */
  protected readonly evaluatedBefore = computed(() => {
    const [doc, list] = [this.latest(), this.sourceList()];
    return doc?.evaluation && list ? between(doc.evaluation.evaluatedAt, list.context.evaluatedAt) : null;
  });

  protected readonly ages = computed(() => {
    const doc = this.latest();
    return this.sourceList()!.sources.map((s) => {
      const age = spanText(s.freshness?.age);
      const limit = spanText(s.freshness?.threshold);
      return {
        source: s.source,
        configured: s.configured,
        freshness: visible(s.freshness?.state ?? 'Not reported'),
        age: `${age === null ? 'Age not known' : `${age} old`}${limit === null ? '' : `, limit ${limit}`}`,
        complete: s.latestComplete === null ? 'None' : visible(s.latestComplete.closedAt ?? s.latestComplete.receivedAt ?? 'Time not reported'),
        health: visible(s.health),
        since: usable(doc) ? SINCE_TEXT[sinceEvaluation(s, doc)] : 'Not known',
      };
    });
  });

  protected readonly groups = computed(() => byStanding(this.correctionList()!));

  /** Said by a region that is always there, once every part has its answer. Errors are alerts of their own. */
  protected readonly announcement = computed(() => {
    if (this.access.refusal() !== null) {
      return '';
    }
    if (this.readings.some((r) => r.resource.isLoading())) {
      return 'Loading the posture';
    }
    const parts = [this.found(), this.latest(), this.sourceList(), this.notOffered() ? [] : this.correctionList()];
    const unread = parts.filter((part) => part === null).length;
    const evaluation = this.counted()?.evaluation;
    const rules = this.unread().length > 0 && this.found() !== null ? ` The findings of ${this.unread().join(', ')} could not be read.` : '';
    const found = evaluation === undefined ? '' : evaluation === null ? ' Never evaluated.' : ` ${evaluation.openFindings} open in all. ${blindSpots(evaluation)}`;
    return `Posture read.${unread > 0 ? ` ${unread} of 4 parts could not be read.` : ''}${rules}${found}`;
  });

  protected number(count: Count): string {
    return count.number === null ? 'Not known' : count.exact ? `${count.number}` : `At least ${count.number}`;
  }

  /** A rule that was not read has no number, not even "at least". */
  protected findingNumber(rule: { read: boolean }, count: Count): string {
    return rule.read ? this.number(count) : 'Not read';
  }

  protected readFindingsAgain(): void {
    const unread = this.unread();
    this.asked().filter((f) => unread.includes(f.rule)).forEach((f) => f.retry());
  }

  protected readAgain(): void {
    this.readings.forEach((r) => r.retry());
  }

  private understood<T>(resource: { hasValue(): boolean; value(): unknown }, is: (value: unknown) => value is T): T | null {
    const value = resource.hasValue() ? resource.value() : null;
    return is(value) ? value : null;
  }

  private sight(rule: string, doc: Parameters<typeof coverageOf>[1] | null): string {
    if (rule === 'G05') {
      return 'These are the controls not evaluable';
    }
    if (doc === null) {
      return 'What it could see is not known';
    }
    const { controls, blind, objects } = coverageOf(rule, doc);
    if (controls === 0) {
      return 'No control ran: nothing was seen';
    }
    if (blind === 0 && objects.number === 0) {
      return 'Judged every object of its controls';
    }
    const left = objects.number === null ? 'objects not judged: number not known' : `${this.number(objects).toLowerCase()} ${objects.number === 1 ? 'object' : 'objects'} not judged`;
    return `Not all was judged: ${[...(blind > 0 ? [`${blind} of ${controls} controls not evaluable`] : []), ...(objects.number === 0 ? [] : [left])].join(', ')}`;
  }
}

const SINCE_TEXT = {
  same: 'Judged on these data',
  changed: 'Changed since: judged on other data',
  'not-judged': 'Read, but no rule judged it',
  'not-used': 'Not used by it',
} as const;
