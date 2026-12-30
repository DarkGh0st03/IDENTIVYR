import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { pageResource } from '../auth/api-access';
import { AskAbout } from '../access/ask-about';
import { identityQuestion } from '../access/lists-prepare';
import { ApiError } from '../identity/identity-ui';
import { queryKey } from '../identity/url-state';
import { ProposeCorrection } from '../remediation/propose-correction';
import { findingRequest, isFindingId } from './governance-api';
import {
  AccountWithoutPerson,
  ApprovedBindingMissing,
  ApprovedMemberMissing,
  BindingDivergence,
  BindingSubject,
  ControlNotEvaluable,
  CredentialOutOfPolicy,
  DatabaseGrant,
  DatabaseMembership,
  DatabasePrivileges,
  EntrustedAccount,
  EntrustedMembership,
  FindingCoverage,
  FindingDocument,
  FindingEvidence,
  IncompatibleMembership,
  LeaverAccount,
  MemberNotAdmitted,
  NoValidOwner,
  PersonalRoleWithoutPerson,
  Reason,
  RoleOptions,
} from './governance.models';
import { AXIS_TEXT, CREDENTIAL_STATE_TEXT, KIND_TEXT, SEVERITY_TEXT, STATE_TEXT, bindingName, changeText, findingContradictsItself, isApproval, problemText, textOf, titleText } from './governance-text';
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

/** What G08 compares: the options of a membership, or privileges on an object. */
@Component({
  selector: 'idv-database-rights',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <dl class="facts">
      @for (r of rows(); track r[0]) {
        <dt>{{ r[0] }}</dt>
        <dd><bdi>{{ r[1] }}</bdi></dd>
      }
    </dl>
  `,
})
export class DatabaseRights {
  readonly rights = input.required<RoleOptions | DatabasePrivileges>();
  protected readonly rows = computed<[string, string][]>(() => {
    const r = this.rights();
    const yes = (value: boolean) => (value ? 'Yes' : 'No');
    const list = (names: string[]) => names.map(visible).join(', ') || 'None';
    return 'privileges' in r
      ? [['Privileges', list(r.privileges)], ['Of these, it can give to others', list(r.grantable)]]
      : [['Can give the role to others (ADMIN)', yes(r.admin)], ['Has its privileges at once (INHERIT)', yes(r.inherit)], ['Can become the role (SET)', yes(r.set)]];
  });
}

/** One finding (GET /governance/findings/{id}): what is wrong, on what it rests and how it got here. Its only action is a proposal. */
@Component({
  selector: 'idv-finding-detail-page',
  imports: [ApiError, AskAbout, DatabaseRights, EvaluationLine, ExceptionView, FindingObject, FindingProof, ObjectRefView, ProposeCorrection, Reasons, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <p><a routerLink="/findings">All open findings</a></p>
    <h2 #heading tabindex="-1">{{ title() }}</h2>
    @if (key() === null) {
      <div class="alert" role="alert" data-testid="invalid-key">
        <strong>Invalid address</strong>
        <p>The address does not carry a well-formed finding identifier.</p>
      </div>
    } @else if (page.error()) {
      <idv-api-error [error]="page.error()" [details]="errors" [titles]="titles" (retry)="heading.focus(); page.retry()" />
    } @else if (document.hasValue() && document.value().finding.id !== key()) {
      <div class="alert" role="alert" data-testid="other-finding">
        <strong>The answer is about another finding</strong>
        <p>It is not shown. Nothing is concluded about the finding of this address.</p>
      </div>
    } @else if (document.hasValue()) {
      @let doc = document.value();
      @let f = doc.finding;
      <idv-evaluation-line [evaluation]="doc.evaluation" />

      <section class="panel" aria-labelledby="finding-heading">
        <h3 id="finding-heading" data-testid="statement">
          {{ text(texts.kind, f.kind) }}@if (f.problem) {: {{ problemOf(f.kind, f.problem) }}}
        </h3>
        <dl class="facts" data-testid="finding">
          <dt>Object</dt>
          <dd><idv-finding-object [finding]="f" /></dd>
          <dt>Severity</dt>
          <dd>{{ text(texts.severity, f.severity) }}</dd>
          <dt>State</dt>
          <dd data-testid="state">
            <strong>{{ text(texts.state, f.state) }}</strong>. {{ changeText(f, f.change) }}.
            @if (contradicts(doc)) {
              <span class="notice" data-testid="contradiction">The parts of this answer disagree about the state: do not take the finding as closed or as verified.</span>
            }
            @if (switchedOff()) {
              <strong data-testid="switched-off">Its rule is switched off: it is no longer evaluated, and it was not solved.</strong>
            }
            @if (personNoLongerNamed()) {
              <strong data-testid="person-no-longer-named">Closed because the declarations no longer name the person. This does not say that anybody lost the access.</strong>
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
        @if (askable(); as q) {
          <h4>Access of this object</h4>
          <idv-ask-about [question]="q" />
        }
      </section>

      @if (f.latest; as l) {
        <section class="panel" aria-labelledby="latest-heading" data-testid="latest">
          <h3 id="latest-heading">{{ latestHeading() }}</h3>
          <p>Evaluation {{ l.sequence }} of {{ l.evaluatedAt }}: {{ changeText(f, l.change) }}.</p>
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
                <dd><bdi>{{ name(b.observed.namespace, b.observed.name) }}</bdi></dd>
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
        } @else if (missing(); as d) {
          <div class="columns">
            <div data-testid="observed">
              <h4>Observed</h4>
              @if (absenceShown(f.shown.coverage)) {
                <p>
                  Nothing: the reading below is complete and does not have this binding.
                  @if (f.shown.evidence.length > 0) {
                    The observation below is the last one that had it.
                  } @else {
                    No earlier observation of it is reported: it may never have been there.
                  }
                </p>
              } @else {
                <p class="notice" data-testid="absence-not-shown">
                  The answer calls it missing, but shows no complete reading without problems. Do not take the binding as missing.
                </p>
              }
            </div>
            <div data-testid="approved">
              <h4>Approved</h4>
              <dl class="facts">
                <dt>Binding</dt>
                <dd>
                  <bdi>{{ name(d.expected.namespace, d.expected.name) }}</bdi>&ngsp;
                  <span class="ref-type">{{ show(d.expected.type) }}</span>
                </dd>
                <dt>Role</dt>
                <dd><bdi>{{ show(d.approved.roleRef.kind) }} {{ show(d.approved.roleRef.name) }}</bdi></dd>
                <dt>Subjects</dt>
                <dd>
                  <ul>
                    @for (s of d.approved.subjects; track $index) {
                      <li><bdi>{{ subject(s) }}</bdi></li>
                    } @empty {
                      <li>None</li>
                    }
                  </ul>
                </dd>
              </dl>
            </div>
          </div>
        } @else if (database(); as d) {
          <dl class="facts" data-testid="granted">
            @if ('member' in d) {
              <dt>Role</dt>
              <dd><bdi class="ref-id">{{ show(d.role) }}</bdi></dd>
              <dt>Member</dt>
              <dd><bdi class="ref-id">{{ show(d.member) }}</bdi></dd>
            } @else {
              <dt>Object</dt>
              <dd>{{ show(d.on.kind) }} <bdi class="ref-id">{{ show(d.on.name) }}</bdi></dd>
              @if (d.on.schema) {
                <dt>Schema</dt>
                <dd><bdi class="ref-id">{{ show(d.on.schema) }}</bdi></dd>
              }
              @if (d.on.database) {
                <dt>Database</dt>
                <dd><bdi class="ref-id">{{ show(d.on.database) }}</bdi></dd>
              }
              <dt>Grantee</dt>
              <dd>
                @if (d.grantee.public) {
                  <strong>every role of the server (PUBLIC)</strong>
                } @else {
                  role <bdi class="ref-id">{{ show(d.grantee.role ?? '') }}</bdi>
                }
              </dd>
            }
          </dl>
          <div class="columns">
            <div data-testid="observed">
              <h4>Observed</h4>
              @if (approval(f.object.type) && !absenceShown(f.shown.coverage)) {
                <p class="notice" data-testid="absence-not-shown">
                  The answer calls it less than approved, but shows no complete reading without problems. Do not take anything as missing.
                </p>
              }
              @if (d.problem === 'MISSING') {
                @if (absenceShown(f.shown.coverage)) {
                  <p>Nothing: the reading below is complete and does not have it.</p>
                }
              } @else {
                <idv-database-rights [rights]="d.observed" />
              }
            </div>
            <div data-testid="approved">
              <h4>Approved</h4>
              @if (d.approved; as a) {
                <idv-database-rights [rights]="a" />
              } @else {
                <p>Nothing: no approval names it.</p>
              }
            </div>
          </div>
          @if (!approval(f.object.type)) {
            <p data-testid="one-row">
              This is one row of the server, by one grantor. If another role gave the same, that row is a finding of its own: when this one is
              closed, look for the other before you conclude that the access ended.
            </p>
          }
        } @else if (missingMember(); as d) {
          @if (absenceShown(f.shown.coverage)) {
            <p>
              <idv-object-ref [ref]="d.member" /> is approved for the group <idv-object-ref [ref]="d.group" />, and is not in it: not directly, not
              through other groups, and not by its primary group.
            </p>
          } @else {
            <p>Approved: <idv-object-ref [ref]="d.member" />, for the group <idv-object-ref [ref]="d.group" />.</p>
            <p class="notice" data-testid="absence-not-shown">
              The answer calls the member missing, but shows no complete reading without problems. Do not take it as missing.
            </p>
          }
          <p class="digest">Digest of the answer about the membership: {{ d.answerDigest }}</p>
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
        } @else if (personalRole(); as d) {
          <p data-testid="declared-person">
            The declarations say that this role is of <idv-object-ref [ref]="d.declaredPerson" />. Nobody verified it. The role is allowed to log in: that
            somebody can enter was not tried.
            @if (leftBeforeRecordWent()) {
              The last HR record of the person, which is no longer there, said that they had left.
            }
          </p>
          @if (f.state === 'OPEN') {
            <p data-testid="what-to-do">
              @if (d.problem === 'PERSON_TERMINATED' || leftBeforeRecordWent()) {
                If the role is theirs, whoever administers the server can take its login away. If the declarations name the wrong person, they are to be corrected.
              } @else if (d.problem === 'PERSON_NO_LONGER_IN_HR') {
                The person may have left: then whoever administers the server can take the login of the role away. If the person is still there, the HR
                data are to be corrected.
              } @else {
                Whoever writes the declarations can correct the employee number. If it is right, the person is missing from the HR data.
              }
              To declare the role without a person would close the finding, and nobody would lose the access.
            </p>
          }
        } @else if (member(); as d) {
          <p>Group: <idv-object-ref [ref]="d.group" />. Membership: {{ show(d.outcome) }}.</p>
          <p class="digest">Digest of the answer about the membership: {{ d.answerDigest }}</p>
        } @else if (withoutPerson(); as d) {
          @if (d.declaredOwner; as o) {
            <p>The account is declared as not belonging to a person. Its declared owner is <idv-object-ref [ref]="o" />, whose HR record says that they left.</p>
          } @else {
            <p>This does not say that nobody uses the account, or that it should not exist.</p>
            @if (f.state === 'OPEN') {
              <p data-testid="what-to-do">
                @if (d.problem === 'PERSON_NO_LONGER_IN_HR') {
                  The person may have left: then whoever administers the directory can disable the account. Declaring it as belonging to nobody
                  would hide that. If the person is still there, the number or the HR data are to be corrected.
                } @else {
                  Somebody who knows the account can correct its number in the directory, or declare the account if it belongs to nobody. If it is
                  not needed, whoever administers the directory can disable it.
                }
              </p>
            }
          }
        } @else if (incompatible(); as d) {
          <p>
            The person is <idv-object-ref [ref]="f.object" />. The declarations call these two groups incompatible, as
            <bdi class="ref-id">{{ show(d.policy) }}</bdi>. A membership can also come through other groups.
          </p>
          <ul data-testid="memberships">
            @for (m of d.memberships; track $index) {
              <li>
                Group <idv-object-ref [ref]="m.group" />, with the account <idv-object-ref [ref]="m.account" />. Membership: {{ show(m.outcome) }}.
                <br /><span class="digest">Digest of the answer about the membership: {{ m.answerDigest }}</span>
              </li>
            }
          </ul>
        } @else if (entrusted(); as d) {
          <dl class="facts" data-testid="entrusted">
            <dt>Group</dt>
            <dd><idv-object-ref [ref]="d.group" /></dd>
            <dt>Role in midPoint that gives it</dt>
            <dd><idv-object-ref [ref]="d.role" /></dd>
            <dt>Account in the directory</dt>
            <dd>
              @if (d.account; as a) {
                <idv-object-ref [ref]="a" />
              } @else {
                None was found for this person
              }
            </dd>
            <dt>Person in midPoint</dt>
            <dd>
              @if (d.person; as p) {
                <idv-object-ref [ref]="p" />
              } @else {
                midPoint does not say whose the account is
              }
            </dd>
          </dl>
          @if (f.state === 'OPEN') {
            <p data-testid="what-to-do">
              Decide first who is right.
              @if (d.problem === 'NOT_GIVEN_BY_MIDPOINT') {
                If the membership is not wanted, whoever administers the directory can take it away. If it is, the role can be given in midPoint.
              } @else if (d.problem === 'COPIED_FROM_DIRECTORY') {
                Nobody decided this membership in midPoint. If it is not wanted, take the role away there: midPoint would put back what is taken away
                only in the directory. The rule that copies has to be switched off too: while it is on, whoever can write the group in the directory
                gives themselves a role in midPoint.
              } @else if (d.problem === 'GIVEN_BUT_MISSING') {
                If the membership is wanted, midPoint can be asked to reconcile the person. If it is not, take the role away in midPoint: it would
                put the membership back.
              }
              No correction is offered here.
            </p>
          }
          @if (d.answerDigest) {
            <p class="digest">Digest of the answer about the membership: {{ d.answerDigest }}</p>
          }
        } @else if (entrustedAccount(); as d) {
          <p>
            midPoint keeps this account as <idv-object-ref [ref]="d.midpointAccount" />, of <idv-object-ref [ref]="d.person" />. What is compared is the
            state that midPoint recorded for the account, and not that of the person.
          </p>
          @if (f.state === 'OPEN') {
            <p data-testid="what-to-do">
              Decide first who is right, then change it in midPoint: it can undo what is changed only in the directory. No correction is offered here.
            </p>
          }
        } @else if (credential(); as d) {
          <dl class="facts" data-testid="credential">
            <dt>Judged</dt>
            <dd>{{ show(text(texts.axis, d.axis)) }}</dd>
            <dt>What is wrong</dt>
            <dd>{{ show(text(texts.credentialState, d.state)) }}</dd>
            <dt>The policy</dt>
            <dd>
              <ul>
                <li>{{ d.expiryRequired ? 'The password must have an expiry' : 'No expiry of the password is asked for' }}</li>
                <li>{{ d.maxAgeDays === null ? 'No greatest age of the password' : 'Greatest age of the password: ' + days(d.maxAgeDays) }}</li>
                <li>{{ d.warnBeforeDays === null ? 'No notice before an expiry' : 'Notice before an expiry: ' + days(d.warnBeforeDays) }}</li>
              </ul>
            </dd>
          </dl>
          <p data-testid="no-date">
            The finding has no date of the credential. It says nothing of who uses the account, or of whether anybody tried to sign in with it.
          </p>
          @if (f.state === 'OPEN') {
            <p data-testid="what-to-do">
              @if (d.axis === 'ACCOUNT_EXPIRY') {
                Somebody who answers for the account decides: if it is not needed, whoever administers its system can disable it; if it is, its expiry
                can be moved.
              } @else {
                If the account is not needed, whoever administers its system can disable it. If it is, its password can be changed, or given an expiry
                where none is set.
                @if (d.axis === 'PASSWORD_EXPIRY' && f.object.type === 'pg.role') {
                  In PostgreSQL the expiry is set apart from the password (VALID UNTIL): a new password alone does not move it.
                }
              }
              To loosen the policy would solve nothing: the finding could close, and the credential would be the same. To take the whole policy out
              leaves the finding open, and no longer verified.
            </p>
          }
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
              <strong>{{ changeText(f, h.change) }}</strong>, severity {{ text(texts.severity, h.severity) }}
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
      <p data-testid="loading">Loading the finding…</p>
    }
  `,
})
export class FindingDetailPage {
  readonly id = input<string | undefined, unknown>(undefined, { transform: queryKey });
  protected readonly errors = GOVERNANCE_ERRORS;
  protected readonly titles = GOVERNANCE_TITLES;
  protected readonly show = visible;
  protected readonly name = bindingName;
  protected readonly text = textOf;
  protected readonly changeText = changeText;
  protected readonly contradicts = findingContradictsItself;
  protected readonly problemOf = problemText;
  protected readonly texts = {
    severity: SEVERITY_TEXT, state: STATE_TEXT, kind: KIND_TEXT, axis: AXIS_TEXT, credentialState: CREDENTIAL_STATE_TEXT,
  };
  protected readonly days = (n: number) => `${n} ${n === 1 ? 'day' : 'days'}`;

  protected readonly key = computed(() => {
    const id = this.id();
    return isFindingId(id) ? id : null;
  });
  protected readonly page = pageResource<FindingDocument>(() => {
    const id = this.key();
    return id === null ? undefined : findingRequest(id);
  });
  protected readonly document = this.page.resource;

  /** One heading for the page, whatever it shows: the focus rests on it while the finding is read. */
  protected readonly title = computed(() => {
    const finding = this.document.hasValue() ? this.document.value().finding : null;
    return finding !== null && finding.id === this.key() ? `${finding.rule}: ${titleText(finding.rule, finding.kind)}` : 'Finding';
  });

  private readonly detail = computed(() => (this.document.hasValue() ? this.document.value().finding.shown.detail : null));
  protected readonly binding = computed(
    () => this.as<BindingDivergence>('binding-divergence') ?? this.as<BindingDivergence>('cluster-binding-divergence'),
  );
  protected readonly missing = computed(() => this.as<ApprovedBindingMissing>('approved-binding-missing'));
  protected readonly database = computed(
    () =>
      this.as<DatabaseMembership>('database-membership-divergence') ?? this.as<DatabaseMembership>('approved-database-membership-missing') ??
      this.as<DatabaseGrant>('database-grant-divergence') ?? this.as<DatabaseGrant>('approved-database-grant-missing'),
  );
  protected readonly missingMember = computed(() => this.as<ApprovedMemberMissing>('approved-member-missing'));
  protected readonly approval = isApproval;
  protected readonly leaver = computed(() => this.as<LeaverAccount>('leaver-account'));
  protected readonly owner = computed(() => this.as<NoValidOwner>('no-valid-owner'));
  protected readonly personalRole = computed(() => this.as<PersonalRoleWithoutPerson>('personal-role-without-person'));
  protected readonly member = computed(() => this.as<MemberNotAdmitted>('member-not-admitted'));
  protected readonly withoutPerson = computed(() => this.as<AccountWithoutPerson>('account-without-person'));
  protected readonly incompatible = computed(() => this.as<IncompatibleMembership>('incompatible-membership'));
  protected readonly entrusted = computed(() => this.as<EntrustedMembership>('entrusted-membership'));
  protected readonly entrustedAccount = computed(() => this.as<EntrustedAccount>('entrusted-account'));
  protected readonly credential = computed(() => this.as<CredentialOutOfPolicy>('credential-out-of-policy'));
  protected readonly control = computed(() => this.as<ControlNotEvaluable>('control-not-evaluable'));
  protected readonly raw = computed(() => visibleLines(JSON.stringify(this.detail(), null, 2)));

  protected readonly switchedOff = computed(
    () => this.document.hasValue() && (this.document.value().finding.latest?.reasons ?? []).some((r) => r.code === 'rule-disabled'),
  );

  /** HR deleted the record of somebody who had left: the core calls the person missing, and keeps what the record said. */
  protected readonly leftBeforeRecordWent = computed(
    () =>
      this.personalRole()?.problem === 'PERSON_NO_LONGER_IN_HR' &&
      this.document.value()!.finding.shown.evidence.some((e) => e.role === 'declared-person' && e.values['employment'] === 'terminated'),
  );

  /** A role that is only called a person's again is not looked at any more, whoever left (ADR-051, point 21). */
  protected readonly personNoLongerNamed = computed(() => {
    const finding = this.document.hasValue() ? this.document.value().finding : null;
    return finding?.state === 'CLOSED' && finding.kind === 'personal-role-without-person' && (finding.latest?.reasons ?? []).some((r) => r.code === 'declared-personal');
  });

  protected readonly askable = computed(() => (this.document.hasValue() ? identityQuestion(this.document.value().finding.object) : null));

  protected readonly latestHeading = computed(() => {
    const change = this.document.hasValue() ? this.document.value().finding.latest?.change : undefined;
    return change === 'NOT_VERIFIABLE' ? 'Why it could not be verified again' : 'What the latest evaluation says';
  });

  private as<T extends { kind: string }>(kind: T['kind']): T | null {
    const detail = this.detail();
    return detail?.kind === kind ? (detail as unknown as T) : null;
  }

  /** That something approved is absent rests on its reading alone: with none, or with one that has problems, nothing shows it. */
  protected absenceShown(coverage: readonly FindingCoverage[]): boolean {
    return coverage.length > 0 && coverage.every((c) => c.runId !== null && c.blocking.length + c.qualifying.length === 0);
  }

  protected subject(s: BindingSubject): string {
    return `${visible(s.kind)} ${bindingName(s.namespace, s.name)}${(s.occurrences ?? 1) > 1 ? ` (${s.occurrences} times)` : ''}`;
  }

  protected counts(objects: Record<string, number>): [string, number][] {
    return Object.entries(objects);
  }
}

function visibleLines(text: string): string {
  return text.split('\n').map(visible).join('\n');
}
