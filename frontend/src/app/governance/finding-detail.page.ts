import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { pageResource } from '../auth/api-access';
import { ApiError } from '../identity/identity-ui';
import { queryKey } from '../identity/url-state';
import { ProposeCorrection } from '../remediation/propose-correction';
import { findingRequest, isFindingId } from './governance-api';
import {
  BindingDivergence,
  BindingSubject,
  ControlNotEvaluable,
  FindingCoverage,
  FindingDocument,
  FindingEvidence,
  LeaverAccount,
  MemberNotAdmitted,
  NoValidOwner,
  Reason,
} from './governance.models';
import { KIND_TEXT, PROBLEM_TEXT, RULE_TEXT, SEVERITY_TEXT, STATE_TEXT, changeText, findingContradictsItself, textOf } from './governance-text';
import { EvaluationLine, ExceptionView, FindingObject, GOVERNANCE_ERRORS, GOVERNANCE_TITLES, ObjectRefView, Reasons } from './governance-ui';

/** The observations and readings a statement rests on. */
@Component({
  selector: 'idv-finding-proof',
  imports: [ObjectRefView, Reasons],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h4>Observations</h4>
    @for (e of evidence(); track $index) {
      <dl class="facts" data-testid="evidence">
        <dt>{{ show(e.role) }}</dt>
        <dd><idv-object-ref [ref]="e.object" /></dd>
        @for (v of entries(e.values); track v[0]) {
          <dt>{{ show(v[0]) }}</dt>
          <dd><bdi>{{ show(v[1]) || '(empty)' }}</bdi></dd>
        }
        <dt>Observed</dt>
        <dd>since {{ e.observed.since }}; {{ e.observed.standing }}, {{ e.observed.age }}</dd>
        @if (e.observed.reasons.length > 0) {
          <dt>Reservations</dt>
          <dd><idv-reasons [reasons]="e.observed.reasons" /></dd>
        }
        <dt>Run and observation</dt>
        <dd class="digest">{{ e.observed.runId }}, {{ e.observed.observationId }}</dd>
      </dl>
    } @empty {
      <p data-testid="no-evidence">None reported.</p>
    }
    <h4>Readings it depends on</h4>
    @if (coverage().length > 0) {
      <details [open]="coverage().length <= 8">
        <summary data-testid="coverage-summary">{{ coverage().length }} in all, {{ troubled() }} with problems</summary>
      <div class="table-scroll" tabindex="0" role="region" aria-label="Readings, scrollable">
        <table data-testid="coverage">
          <thead>
            <tr>
              <th scope="col">Source</th>
              <th scope="col">Partition</th>
              <th scope="col">Type</th>
              <th scope="col">Problems</th>
              <th scope="col">Run</th>
            </tr>
          </thead>
          <tbody>
            @for (c of coverage(); track $index) {
              <tr>
                <td>{{ show(c.source) }}</td>
                <td>{{ show(c.partition) }}</td>
                <td>{{ show(c.type) }}</td>
                <td>
                  @if (c.blocking.length + c.qualifying.length > 0) {
                    <idv-reasons [reasons]="problems(c)" />
                  } @else {
                    None
                  }
                </td>
                <td class="digest">{{ c.runId ?? 'Never read' }}</td>
              </tr>
            }
          </tbody>
        </table>
      </div>
      </details>
    } @else {
      <p>None reported.</p>
    }
  `,
})
export class FindingProof {
  readonly evidence = input.required<readonly FindingEvidence[]>();
  readonly coverage = input.required<readonly FindingCoverage[]>();
  protected readonly show = visible;
  protected readonly troubled = computed(() => this.coverage().filter((c) => this.problems(c).length > 0).length);

  /** The core repeats the reading in each of its problems; the row already names it. */
  protected problems(c: FindingCoverage): Reason[] {
    const own = `${c.source}/${c.partition}/${c.type}`;
    return [...c.blocking, ...c.qualifying].map((r) => (r.detail === own ? { ...r, detail: '' } : r));
  }

  protected entries(values: Record<string, string>): [string, string][] {
    return Object.entries(values);
  }
}

/** One finding (GET /governance/findings/{id}): what is wrong, on what it rests and how it got here. Its only action is a proposal. */
@Component({
  selector: 'idv-finding-detail-page',
  imports: [ApiError, EvaluationLine, ExceptionView, FindingObject, FindingProof, ObjectRefView, ProposeCorrection, Reasons, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <p><a routerLink="/findings">All open findings</a></p>
    @if (key() === null) {
      <h2>Finding</h2>
      <div class="alert" role="alert" data-testid="invalid-key">
        <strong>Invalid address</strong>
        <p>The address does not carry a well-formed finding identifier.</p>
      </div>
    } @else if (page.error()) {
      <h2>Finding</h2>
      <idv-api-error [error]="page.error()" [details]="errors" [titles]="titles" (retry)="page.retry()" />
    } @else if (document.hasValue() && document.value().finding.id !== key()) {
      <h2>Finding</h2>
      <div class="alert" role="alert" data-testid="other-finding">
        <strong>The answer is about another finding</strong>
        <p>It is not shown. Nothing is concluded about the finding of this address.</p>
      </div>
    } @else if (document.hasValue()) {
      @let doc = document.value();
      @let f = doc.finding;
      <h2>{{ f.rule }}: {{ text(texts.rule, f.rule) }}</h2>
      <idv-evaluation-line [evaluation]="doc.evaluation" />

      <section class="panel" aria-labelledby="finding-heading">
        <h3 id="finding-heading" data-testid="statement">
          {{ text(texts.kind, f.kind) }}@if (f.problem) {: {{ text(texts.problem, f.problem) }}}
        </h3>
        <dl class="facts" data-testid="finding">
          <dt>Object</dt>
          <dd><idv-finding-object [finding]="f" /></dd>
          <dt>Severity</dt>
          <dd>{{ text(texts.severity, f.severity) }}</dd>
          <dt>State</dt>
          <dd data-testid="state">
            <strong>{{ text(texts.state, f.state) }}</strong>. {{ changeText(f.rule, f.change) }}.
            @if (contradicts(doc)) {
              <span class="notice" data-testid="contradiction">The parts of this answer disagree about the state: do not take the finding as closed or as verified.</span>
            }
            @if (switchedOff()) {
              <strong data-testid="switched-off">Its rule is switched off: it is no longer evaluated, and it was not solved.</strong>
            }
            @if (f.reopened) {
              <span class="tag tag-candidate">Reopened</span> It had been closed before.
            }
          </dd>
          <dt>Exception</dt>
          <dd>
            @if (f.exception; as x) {
              <idv-exception [exception]="x" />
            } @else {
              None
            }
          </dd>
          <dt>Opened</dt>
          <dd>{{ f.openedAt }}</dd>
          <dt>Last seen by</dt>
          <dd>evaluation {{ f.shown.sequence }} of {{ f.shown.evaluatedAt }}</dd>
          <dt>Identifier</dt>
          <dd class="digest">{{ f.id }}</dd>
          <dt>Digest of the divergence</dt>
          <dd class="digest">{{ f.condition }}</dd>
        </dl>
      </section>

      @if (f.latest; as l) {
        <section class="panel" aria-labelledby="latest-heading" data-testid="latest">
          <h3 id="latest-heading">{{ latestHeading() }}</h3>
          <p>Evaluation {{ l.sequence }} of {{ l.evaluatedAt }}: {{ changeText(f.rule, l.change) }}.</p>
          <idv-reasons [reasons]="l.reasons" />
          <idv-finding-proof [evidence]="l.evidence" [coverage]="l.coverage" />
        </section>
      }

      <section class="panel" aria-labelledby="shown-heading" data-testid="shown">
        <h3 id="shown-heading">{{ f.latest || f.state === 'CLOSED' ? 'What was wrong when it was last seen' : 'What is wrong' }}</h3>
        @if (binding(); as b) {
          <div class="columns">
            <div data-testid="observed">
              <h4>Observed</h4>
              <dl class="facts">
                <dt>Binding</dt>
                <dd><bdi>{{ show(b.observed.namespace) }}/{{ show(b.observed.name) }}</bdi></dd>
                <dt>UID</dt>
                <dd class="digest" data-testid="uid">{{ show(b.observed.uid) }}</dd>
                <dt>Role</dt>
                <dd><bdi>{{ show(b.observed.roleRef.kind) }} {{ show(b.observed.roleRef.name) }}</bdi></dd>
                <dt>Subjects</dt>
                <dd>
                  <ul>
                    @for (s of b.observed.subjects; track $index) {
                      <li><bdi>{{ subject(s) }}</bdi></li>
                    } @empty {
                      <li>None</li>
                    }
                  </ul>
                </dd>
              </dl>
            </div>
            <div data-testid="approved">
              <h4>Approved</h4>
              @if (b.approved; as a) {
                <dl class="facts">
                  <dt>Role</dt>
                  <dd><bdi>{{ show(a.roleRef.kind) }} {{ show(a.roleRef.name) }}</bdi></dd>
                  <dt>Subjects</dt>
                  <dd>
                    <ul>
                      @for (s of a.subjects; track $index) {
                        <li><bdi>{{ subject(s) }}</bdi></li>
                      } @empty {
                        <li>None</li>
                      }
                    </ul>
                  </dd>
                </dl>
              } @else {
                <p>Nothing: no approval names this binding.</p>
              }
            </div>
          </div>
        } @else if (leaver(); as d) {
          <p>The holder is <idv-object-ref [ref]="d.person" />, whose HR record says that they left.</p>
        } @else if (owner(); as d) {
          <p>
            Declared owner:
            @if (d.declaredOwner; as o) {
              <idv-object-ref [ref]="o" />
            } @else {
              none
            }
          </p>
        } @else if (member(); as d) {
          <p>Group: <idv-object-ref [ref]="d.group" />. Membership: {{ show(d.outcome) }}.</p>
          <p class="digest">Digest of the answer about the membership: {{ d.answerDigest }}</p>
        } @else if (control(); as d) {
          <p>Control {{ show(d.control) }} on {{ show(f.object.source) }}. Problems with what it reads:</p>
          <idv-reasons [reasons]="d.coverageProblems" />
          <p>Objects it could not evaluate, by reason. One object can count under several reasons:</p>
          <ul data-testid="blind-objects">
            @for (o of counts(d.objects); track o[0]) {
              <li>{{ o[1] }}: <idv-reasons [reasons]="[{ code: o[0], detail: '' }]" /></li>
            } @empty {
              <li>None reported.</li>
            }
          </ul>
        } @else {
          <p class="notice" data-testid="unknown-detail">The console does not know this kind of finding, so it shows its details as they are.</p>
          <pre class="digest" data-testid="raw-detail">{{ raw() }}</pre>
        }
        @if (f.shown.qualifications.length > 0) {
          <h4>Reservations</h4>
          <idv-reasons [reasons]="f.shown.qualifications" />
        }
        <idv-finding-proof [evidence]="f.shown.evidence" [coverage]="f.shown.coverage" />
      </section>

      @if (f.rule === 'G03') {
        <idv-propose-correction [finding]="f" [doubtful]="contradicts(doc)" />
      }

      <section class="panel" aria-labelledby="history-heading">
        <h3 id="history-heading">History</h3>
        @if (!doc.historyComplete) {
          <p class="notice" data-testid="history-incomplete">Only the most recent part of the history was read. It is longer than this.</p>
        }
        <ol class="path" data-testid="history">
          @for (h of doc.history; track $index) {
            <li>
              <strong>{{ changeText(f.rule, h.change) }}</strong>, severity {{ text(texts.severity, h.severity) }}
              <br />
              @if (h.evaluations === 1) {
                Evaluation {{ h.from.sequence }} of {{ h.from.evaluatedAt }}
              } @else {
                {{ h.evaluations }} evaluations, from {{ h.from.sequence }} of {{ h.from.evaluatedAt }} to {{ h.to.sequence }} of {{ h.to.evaluatedAt }}
              }
              @if (h.exception; as x) {
                <br /><idv-exception [exception]="x" />
              }
            </li>
          }
        </ol>
      </section>
    } @else {
      <h2>Finding</h2>
      <p data-testid="loading">Loading the finding…</p>
    }
  `,
})
export class FindingDetailPage {
  readonly id = input<string | undefined, unknown>(undefined, { transform: queryKey });
  protected readonly errors = GOVERNANCE_ERRORS;
  protected readonly titles = GOVERNANCE_TITLES;
  protected readonly show = visible;
  protected readonly text = textOf;
  protected readonly changeText = changeText;
  protected readonly contradicts = findingContradictsItself;
  protected readonly texts = {
    rule: RULE_TEXT, severity: SEVERITY_TEXT, state: STATE_TEXT, kind: KIND_TEXT, problem: PROBLEM_TEXT,
  };

  protected readonly key = computed(() => {
    const id = this.id();
    return isFindingId(id) ? id : null;
  });
  protected readonly page = pageResource<FindingDocument>(() => {
    const id = this.key();
    return id === null ? undefined : findingRequest(id);
  });
  protected readonly document = this.page.resource;

  private readonly detail = computed(() => (this.document.hasValue() ? this.document.value().finding.shown.detail : null));
  protected readonly binding = computed(() => this.as<BindingDivergence>('binding-divergence'));
  protected readonly leaver = computed(() => this.as<LeaverAccount>('leaver-account'));
  protected readonly owner = computed(() => this.as<NoValidOwner>('no-valid-owner'));
  protected readonly member = computed(() => this.as<MemberNotAdmitted>('member-not-admitted'));
  protected readonly control = computed(() => this.as<ControlNotEvaluable>('control-not-evaluable'));
  protected readonly raw = computed(() => visibleLines(JSON.stringify(this.detail(), null, 2)));

  protected readonly switchedOff = computed(
    () => this.document.hasValue() && (this.document.value().finding.latest?.reasons ?? []).some((r) => r.code === 'rule-disabled'),
  );

  protected readonly latestHeading = computed(() => {
    const change = this.document.hasValue() ? this.document.value().finding.latest?.change : undefined;
    return change === 'NOT_VERIFIABLE' ? 'Why it could not be verified again' : 'What the latest evaluation says';
  });

  private as<T extends { kind: string }>(kind: T['kind']): T | null {
    const detail = this.detail();
    return detail?.kind === kind ? (detail as unknown as T) : null;
  }

  protected subject(s: BindingSubject): string {
    const name = s.namespace ? `${visible(s.namespace)}/${visible(s.name)}` : visible(s.name);
    return `${visible(s.kind)} ${name}${(s.occurrences ?? 1) > 1 ? ` (${s.occurrences} times)` : ''}`;
  }

  protected counts(objects: Record<string, number>): [string, number][] {
    return Object.entries(objects);
  }
}

function visibleLines(text: string): string {
  return text.split('\n').map(visible).join('\n');
}
