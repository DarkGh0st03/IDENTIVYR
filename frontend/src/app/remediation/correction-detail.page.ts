import { ChangeDetectionStrategy, Component, ElementRef, computed, input, viewChild } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { pageResource } from '../auth/api-access';
import { ApiProblem } from '../identity/identity-api';
import { ApiError } from '../identity/identity-ui';
import { queryKey } from '../identity/url-state';
import { textOf } from '../governance/governance-text';
import { REMEDIATIONS_URL, isOperationId, isRemediation, webAddress } from './remediation-api';
import { PermissionQuestion, RemediationDetail } from './remediation.models';
import { STATE_TEXT, answerText, authorityText, detailText, gapText, isContradiction, outcomeText, standingOf, statusText, verifierClockBehind } from './remediation-text';

const ERRORS: Partial<Record<ApiProblem, string>> = {
  'not-found': 'The core has no correction with this identifier, or does not offer corrections.',
  unavailable: 'The history of the corrections, or the ledger that records this reading, is not available. Nothing was concluded.',
};

/**
 * One correction (GET /remediations/{operation}): where it stands, what the result rests on, the exact document and the course.
 * It links the authority and never approves.
 */
@Component({
  selector: 'idv-correction-detail-page',
  imports: [ApiError, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <p><a routerLink="/corrections">All corrections</a></p>
    <h2 #heading tabindex="-1">Correction</h2>
    <p class="visually-hidden" role="status" data-testid="announcement">{{ announcement() }}</p>
    @if (key() === null) {
      <div class="alert" role="alert" data-testid="invalid-key">
        <strong>Invalid address</strong>
        <p>The address does not carry a well-formed identifier of a correction.</p>
      </div>
    } @else if (page.error()) {
      <idv-api-error [error]="page.error()" [details]="errors" [titles]="titles" (retry)="again()" />
    } @else if (resource.hasValue()) {
      @if (other()) {
        <div class="alert" role="alert" data-testid="other-correction">
          <strong>The answer is about another correction</strong>
          <p>It is not shown. Nothing is concluded about the correction of this address.</p>
        </div>
      } @else if (detail(); as d) {
        @let s = stand();
        <p>
          Deletion of role binding <bdi class="ref-id" data-testid="binding">{{ show(d.summary.namespace) }}/{{ show(d.summary.binding) }}</bdi> in
          {{ show(d.summary.source) }}, for <a [routerLink]="['/findings/detail']" [queryParams]="{ id: d.summary.finding }">this finding</a>.
          <button type="button" data-testid="read-again" (click)="again()">Read again</button>
        </p>
        <section class="panel" aria-labelledby="standing-heading">
          <h3 id="standing-heading">How it stands</h3>
          <div [class]="'verdict verdict-' + s.tone" data-testid="standing" [attr.data-tone]="s.tone">
            <span class="verdict-symbol" aria-hidden="true">{{ s.symbol }}</span>
            <div>
              <p class="verdict-title" data-testid="standing-title">{{ s.title }}</p>
              <p>{{ s.explanation }}</p>
              @if (d.summary.outcome; as o) {
                <p data-testid="outcome"><strong>Reported by the executor, not the result:</strong> {{ show(outcome(o)) }}. <span class="code">{{ show(o) }}</span></p>
              }
            </div>
          </div>
          @if (contradiction(); as why) {
            <div class="alert" role="alert" data-testid="contradiction">
              <strong>The approval authority contradicts the core</strong>
              <p>{{ detailOf(why) }} The correction stays open. A person has to compare both ledgers.</p>
            </div>
          }
          @if (d.summary.state !== 'CLOSED') {
            <p data-testid="authority">
              @if (authority(); as address) {
                <a [href]="address" target="_blank" rel="noopener noreferrer">Open the approval authority</a> (another site, with its own sign-in).
              } @else {
                The address of the approval authority is not one this console can open: <span class="ref-id">{{ show(d.authority) }}</span>
              }
              Check that it shows the digest below before you decide there.
            </p>
          }
        </section>

        @if (verification(); as v) {
          <section class="panel" aria-labelledby="verification-heading" data-testid="verification">
            <h3 id="verification-heading">What the result rests on</h3>
            <dl class="facts" data-testid="conditions">
              <dt>The approved binding is gone</dt>
              <dd>{{ status(v.conditions.bindingAbsent) }}</dd>
              <dt>No binding with its name was made again</dt>
              <dd>{{ status(v.conditions.notRecreated) }}</dd>
              <dt>The cluster denies what it gave</dt>
              <dd>{{ status(v.conditions.accessRemoved) }}</dd>
            </dl>
            @if (v.stillGivenBy; as others) {
              <div class="notice" data-testid="still-given">
                @if (v.conditions.accessRemoved === 'VIOLATED') {
                  <strong>The cluster still allows some of the access.</strong>
                } @else {
                  <strong>Some of the access is left, although the cluster allowed none of what was asked.</strong>
                }
                @if (others.length > 0) {
                  <p>It comes from:</p>
                  <ul>
                    @for (b of others; track b) {
                      <li><bdi class="ref-id">{{ show(b) }}</bdi></li>
                    }
                  </ul>
                } @else {
                  <p>What gives it was not found in the observed data.</p>
                }
              </div>
            }
            @if (v.gaps.length > 0) {
              <h4>What the questions to the cluster do not cover</h4>
              <ul data-testid="gaps">
                @for (g of v.gaps; track g) {
                  <li>{{ show(gap(g)) }}</li>
                }
              </ul>
            }
            <dl class="facts">
              <dt>Only evidence that began after</dt>
              <dd>{{ v.countsFrom }}</dd>
              <dt>Discovery used</dt>
              <dd>
                @if (v.observationRun) {
                  {{ v.observationComplete ? 'Complete' : 'Not complete' }}, began {{ v.observationStartedAt }}
                  <span class="digest">{{ v.observationRun }}</span>
                } @else {
                  None
                }
              </dd>
              @if (v.bindingOfThatName) {
                <dt>Binding that has the name now</dt>
                <dd class="digest">{{ show(v.bindingOfThatName) }}</dd>
              }
              <dt>Answers of the cluster</dt>
              <dd data-testid="answers">
                @if (v.reviewAskedAt) {
                  {{ v.denied }} denied, {{ v.allowed }} still allowed, {{ v.unanswered }} without an answer, asked from {{ v.reviewAskedAt }} to
                  {{ v.reviewFinishedAt }}
                  @if (clockBehind(v)) {
                    <br />By the clock of the verifier, which is behind the clock of the core: the core gives it the questions only after the time above.
                  }
                } @else {
                  It was not asked
                }
              </dd>
            </dl>
          </section>
        }

        <section class="panel" aria-labelledby="document-heading">
          <h3 id="document-heading">What was proposed</h3>
          <p class="hint">The exact text that is approved. The authority must show the same digest.</p>
          <dl class="facts">
            <dt>Digest</dt>
            <dd class="digest" data-testid="digest">{{ show(d.digest) }}</dd>
            <dt>Proposed by</dt>
            <dd class="digest">{{ show(d.requester) }}</dd>
            <dt>Proposed at</dt>
            <dd>{{ d.summary.proposedAt }}</dd>
            <dt>From discovery</dt>
            <dd class="digest">{{ d.observationRun }}</dd>
            <dt>Operation</dt>
            <dd class="digest">{{ d.summary.operation }}</dd>
          </dl>
          <pre class="digest" data-testid="document">{{ show(d.document) }}</pre>
          <h4>In words, not part of the document</h4>
          <pre data-testid="impact">{{ lines(d.impact) }}</pre>
          <h4>Permissions of the role in the namespace</h4>
          @if (d.questionGaps.length > 0) {
            <ul data-testid="question-gaps">
              @for (g of d.questionGaps; track g) {
                <li>{{ show(gap(g)) }}</li>
              }
            </ul>
          }
          @if (d.questions.length > 0) {
            <div class="table-scroll" tabindex="0" role="region" aria-label="Permissions, scrollable">
              <table data-testid="questions">
                <thead>
                  <tr>
                    <th scope="col">Permission</th>
                    <th scope="col">After the deletion, the cluster says</th>
                  </tr>
                </thead>
                <tbody>
                  @for (p of d.questions; track $index) {
                    <tr>
                      <td><bdi>{{ permission(p) }}</bdi></td>
                      <td>{{ show(answer(p.allowed)) }}</td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          } @else {
            <p>None is listed.</p>
          }
        </section>

        <section class="panel" aria-labelledby="course-heading">
          <h3 id="course-heading">Course</h3>
          <ol class="path" data-testid="events">
            @for (e of d.events; track e.number) {
              <li>
                <strong>{{ text(states, e.state) }}</strong> at {{ e.occurredAt }}
                @if (e.authorityState) {
                  <br />Authority: {{ show(authorityOf(e.authorityState)) }}
                }
                @if (e.outcome) {
                  <br />Attempt {{ e.attempt }}: {{ show(outcome(e.outcome)) }}, reported at {{ e.reportedAt }}
                } @else if (e.attempt !== null) {
                  <br />Attempt {{ e.attempt }}: no outcome yet
                }
                @if (e.detail) {
                  <br />{{ show(detailOf(e.detail)) }}
                }
                <br /><span class="digest">Ledger event {{ e.ledgerEventId }}</span>
              </li>
            }
          </ol>
        </section>
      } @else {
        <div class="alert" role="alert" data-testid="unknown-format">
          <strong>Unexpected response</strong>
          <p>The core answered in a form this console does not know. Conclude nothing from it.</p>
        </div>
      }
    } @else {
      <p data-testid="loading">Loading the correction…</p>
    }
  `,
})
export class CorrectionDetailPage {
  readonly id = input<string | undefined, unknown>(undefined, { transform: queryKey });
  protected readonly errors = ERRORS;
  protected readonly titles: Partial<Record<ApiProblem, string>> = { 'not-found': 'No such correction (404)', unavailable: 'Corrections cannot be read now (503)' };
  private readonly heading = viewChild.required<ElementRef<HTMLElement>>('heading');
  protected readonly show = visible;
  /** A text of several lines: the line breaks are kept, and everything else that is unseen is shown. */
  protected readonly lines = (value: string) => value.split('\n').map(visible).join('\n');
  protected readonly text = textOf;
  protected readonly states = STATE_TEXT;
  protected readonly outcome = outcomeText;
  protected readonly authorityOf = authorityText;
  protected readonly detailOf = detailText;
  protected readonly status = statusText;
  protected readonly gap = gapText;
  protected readonly answer = answerText;
  protected readonly clockBehind = verifierClockBehind;

  protected readonly key = computed(() => {
    const id = this.id();
    return isOperationId(id) ? id : null;
  });
  protected readonly page = pageResource<unknown>(() => (this.key() === null ? undefined : `${REMEDIATIONS_URL}/${this.key()}`));
  protected readonly resource = this.page.resource;
  protected readonly detail = computed<RemediationDetail | null>(() => {
    const value = this.resource.hasValue() ? this.resource.value() : null;
    return isRemediation(value) ? value : null;
  });
  protected readonly other = computed(() => (this.detail()?.summary.operation ?? this.key()) !== this.key());
  protected readonly stand = computed(() => standingOf(this.detail()!));
  private readonly last = computed(() => this.detail()?.events.at(-1) ?? null);
  /** Said by a region that is always there, also after "Read again" when the words are the same. Errors are alerts of their own. */
  protected readonly announcement = computed(() => {
    if (this.key() === null || this.page.error() || this.other()) {
      return '';
    }
    if (this.resource.isLoading()) {
      return 'Loading the correction';
    }
    return this.detail() === null ? '' : this.stand().title;
  });
  protected readonly verification = computed(() => this.last()?.verification ?? null);
  protected readonly contradiction = computed(() => {
    const last = this.last();
    return last !== null && last.state !== 'CLOSED' && isContradiction(last.detail) ? last.detail : null;
  });
  protected readonly authority = computed(() => webAddress(this.detail()?.authority ?? ''));

  protected permission(p: PermissionQuestion): string {
    const what = p.subresource ? `${p.resource}/${p.subresource}` : p.resource;
    return visible(`${p.verb} ${what}`) + (p.apiGroup ? ` in ${visible(p.apiGroup)}` : '') + (p.name ? `, only ${visible(p.name)}` : '');
  }

  /** A retry goes away with the failure, and "Read again" with the answer if the new reading fails: the focus must not go with them. */
  protected again(): void {
    this.heading().nativeElement.focus();
    this.page.retry();
  }
}
