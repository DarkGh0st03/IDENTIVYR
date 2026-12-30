import { ChangeDetectionStrategy, Component, ElementRef, computed, inject, input, output, signal } from '@angular/core';
import { AccessPath, CodedDetails } from './access-answer';
import { CodedDetail } from './access.models';
import { LAYER_TEXT, pathText, visible } from './access-text';
import { KUBERNETES_DOMAIN } from './kubernetes-question';
import { ListEnd, ListTime, NamedCodes } from './list-parts';
import { accountName, listMeaning, numbers, sessionText, stepName } from './lists-text';
import { AccountStep, AccountStepsEvaluation, RoleStep, RoleStepsEvaluation, StepsEvaluation } from './lists.models';
import { Prepared, accountQuestion, accountStepQuestion, identityQuestion, roleStepQuestion } from './lists-prepare';

/** A condition of a chain, and which of its steps have it. */
interface Open {
  condition: CodedDetail;
  steps: number[];
}

/** One line with what the page says about its whole chain. */
interface Row {
  /** Its place in the list, from 1. */
  number: number;
  line: AccountStep | RoleStep;
  /** Who takes the step. */
  by: string;
  /** The line it starts from leads to every account of a namespace: this is one of them, which may not exist. */
  example: string | null;
  to: string;
  /** Everybody from the subject to whom this line leads to. */
  chain: string[];
  open: Open[];
}

const isAccountStep = (line: AccountStep | RoleStep): line is AccountStep => 'namespace' in line;

/**
 * Whom an identity could become (ADR-056 §14). Every line is a possibility that nobody tried. What the list can lack, and the ways that
 * nobody looked for, come before the lines, and each line says what its whole chain leaves open.
 */
@Component({
  selector: 'idv-steps-answer',
  imports: [AccessPath, CodedDetails, ListEnd, ListTime, NamedCodes],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let a = answer();
    @let r = ofRole();
    <section class="panel reach" aria-labelledby="answer-heading" data-testid="steps-answer">
      <h3 id="answer-heading">Answer</h3>
      @if (r?.superuser === true) {
        <p class="notice" data-testid="already-superuser">
          <strong>This role is a superuser already.</strong> It can act as every role, so nobody is listed. The empty list does not mean that it could become nobody.
        </p>
      } @else if (r?.superuser === null) {
        <p class="notice" data-testid="superuser-unknown"><strong>It is not known whether this role is a superuser.</strong> If it is, it can act as every role already.</p>
      }
      @if (r?.reachesSuperuser) {
        <p class="notice" data-testid="reaches-superuser">
          <strong>Among those it could become there is a superuser.</strong> A superuser can act as every role, so nobody was looked for beyond it. The list is not
          complete for this reason: nothing went wrong.
        </p>
      }
      @if (a.complete) {
        <p data-testid="complete">
          <strong>According to the core, nobody is missing from this list whom {{ twoSteps() }} lead to,</strong> on the last reading. This says nothing about the other
          ways below.
        </p>
      } @else {
        <div class="notice" data-testid="incomplete">
          <p><strong>This list can lack somebody.</strong> It is not complete, because:</p>
          <idv-coded-details [items]="a.why" [words]="meaning" />
        </div>
      }
      <div data-testid="not-sought">
        <p><strong>Other ways to another identity, which nobody looked for:</strong></p>
        <idv-named-codes [codes]="a.notSought" [words]="way" />
      </div>
      @if (!a.subjectObserved) {
        <p class="notice" data-testid="not-observed">
          <strong>This identity was not observed.</strong> It may not exist, or what was typed may be wrong. The list says nothing about a real one.
        </p>
      }
      @if (r?.canLogin === false) {
        <p class="notice" data-testid="cannot-log-in">
          This role cannot open a session (NOLOGIN). Only somebody who is acting as this role already could take these steps.
        </p>
      } @else if (r?.canLogin === null) {
        <p class="notice" data-testid="login-unknown">It is not known whether this role can open a session.</p>
      }
      <p data-testid="counts">{{ a.lines.length }} {{ a.lines.length === 1 ? 'line' : 'lines' }}, {{ a.undecided.length }} in doubt. A chain has at most {{ a.maxLength }} steps.</p>
      <idv-list-time [at]="a.provenance.evaluatedAt" />

      <h4>Question answered</h4>
      <dl class="facts" data-testid="asked">
        <dt>Domain and source</dt>
        <dd>{{ show(a.question.domain) }}, <bdi>{{ show(a.question.source) }}</bdi></dd>
        <dt>{{ r ? 'Role' : 'Account' }}</dt>
        <dd><bdi>{{ subject() }}</bdi></dd>
        <dt>Layer</dt>
        <dd>{{ show(layer()) }}</dd>
      </dl>

      <h4>Whom it could become ({{ a.lines.length }})</h4>
      <div data-testid="lines">
        @if (rows().length > 0) {
          <p class="notice">
            <strong>Possible, not tried.</strong> The permissions allow these steps. Nobody saw anybody take them, and the core does not say that they would succeed. One
            chain is given for each line: taking away one of its steps can leave another.
          </p>
          @for (g of groups(); track $index) {
            <h5>{{ g.length === 1 ? 'With one step' : 'With ' + g.length + ' steps' }} ({{ g.rows.length }})</h5>
            <ul class="path">
              @for (row of g.rows; track row.number) {
                @let l = row.line;
                <li data-testid="line" tabindex="-1" [attr.data-line]="row.number">
                  <p>
                    <strong>Line {{ row.number }}.</strong>&ngsp;
                    @if (row.example !== null) {
                      <span data-testid="example">One of the service accounts of namespace <bdi>{{ row.example }}</bdi>, for example <bdi>{{ row.by }}</bdi>, which may not exist,</span>
                    } @else {
                      <bdi data-testid="by">{{ row.by }}</bdi>
                    }
                    could
                    @if (step(l.step); as s) {
                      {{ s }}
                    } @else {
                      take a step that this console does not know (<span class="code">{{ show(l.step) }}</span>) to
                    }
                    <strong><bdi data-testid="to">{{ row.to }}</bdi></strong>&ngsp;
                    <span class="tag tag-candidate">Possible, not tried</span>
                    @if (superuser(l) === true) {
                      <span class="tag tag-severity-high" data-testid="line-superuser">Superuser</span>
                    } @else if (superuser(l) === null) {
                      <span class="tag tag-candidate" data-testid="line-superuser">Not known whether it is a superuser</span>
                    }
                  </p>
                  @if (l.before !== null) {
                    <p data-testid="chain">
                      Whole chain: @for (c of row.chain; track $index; let last = $last) {<bdi>{{ c }}</bdi>@if (!last) {<span aria-hidden="true"> → </span><span class="visually-hidden">, then </span>}}.
                      It starts from <button type="button" data-testid="go-before" (click)="go(l.before + 1)">line {{ l.before + 1 }}</button>
                    </p>
                  }
                  @if (account(l); as k) {
                    <p data-testid="as">
                      @if (k.as === 'TOKEN') {
                        With its token: everything that the account may do could be done.
                      } @else {
                        By impersonation, for single requests: everything that the account may do could be done, except impersonating somebody else. From here only a new pod leads on.
                      }
                    </p>
                    @if (k.account === null) {
                      <div data-testid="every-account">
                        This line is about all the service accounts of the namespace: {{ k.observed }} observed, and {{ k.onlyNamed }} more that are only named by a binding or whose state is not
                        known. The account that was asked about, or one of an earlier line, can be among them.
                        @if (k.gaps.length > 0) {
                          There can be others, because:
                          <idv-coded-details [items]="k.gaps" [words]="meaning" />
                        }
                      </div>
                    } @else if (k.observed === 0) {
                      <p data-testid="not-seen">This account was not observed. A binding names it, or its state is not known.</p>
                    }
                  }
                  <div data-testid="conditions">
                    {{ l.length === 1 ? 'It needs all of this, which nobody observed:' : 'The chain needs all of this, which nobody observed:' }}
                    <ul class="coded">
                      @for (o of row.open; track $index) {
                        <li>
                          @if (l.length > 1) {
                            <strong>{{ o.steps.length === 1 ? 'Step' : 'Steps' }} {{ join(o.steps) }}:</strong>&ngsp;
                          }
                          {{ meaning(o.condition.code) ?? 'The console has no explanation of this code.' }} <span class="code">{{ show(o.condition.code) }}</span>
                          @if (o.condition.detail) {
                            <bdi class="ref-id">{{ show(o.condition.detail) }}</bdi>
                          }
                        </li>
                      }
                    </ul>
                  </div>
                  <details (toggle)="toggle(row.number, $any($event.target).open)">
                    <summary>What allows the step, and questions to prepare<span class="visually-hidden">, line {{ row.number }}</span></summary>
                    @if (opened().has(row.number)) {
                      <idv-access-path [steps]="l.path" />
                      @if (permission(l); as p) {
                        <p class="hint" data-testid="permission-hint">
                          The first question is about the permission that the step rests on, not about the step.
                          @if (l.step === 'admin-self-grant') {
                            The answer to expect is “Potential”, not “Confirmed”: the role does not have the other one yet, and could give it to itself.
                          }
                          It is asked on the last reading at that moment. Nothing is sent before you press Ask.
                        </p>
                        <p><button type="button" data-testid="prepare-permission" (click)="prepare.emit(p)">Prepare the question about this permission</button></p>
                      } @else {
                        <p class="hint" data-testid="no-permission">{{ noPermission(l) }}</p>
                      }
                      @if (reached(l); as p) {
                        <p class="hint">What it reaches is asked about <bdi>{{ row.to }}</bdi>, not about {{ subject() }}, who gets there only if the whole chain succeeds{{ account(l)?.as === 'IMPERSONATION' ? ', and then for single requests' : '' }}.</p>
                        <p><button type="button" data-testid="prepare-reach" (click)="prepare.emit(p)">Prepare the question what <bdi>{{ row.to }}</bdi> reaches</button></p>
                      } @else {
                        <p class="hint" data-testid="no-reach">What it reaches cannot be prepared from this line: it is about many accounts, and that question needs the name of one.</p>
                      }
                    }
                  </details>
                </li>
              }
            </ul>
          }
        } @else if (r?.superuser !== true && stillOpen().length > 0) {
          <p><strong>Nobody is listed. This does not mean that it could become nobody:</strong></p>
          <ul data-testid="still-open">
            @for (o of stillOpen(); track o) {
              <li>{{ o }}</li>
            }
          </ul>
        } @else if (r?.superuser === true) {
          <p>Nobody is listed for a superuser.</p>
        } @else {
          <p data-testid="nobody">No identity was found that {{ twoSteps() }} lead to. The other ways above were not looked for.</p>
        }
      </div>

      <h4>In doubt ({{ a.undecided.length }})</h4>
      <div data-testid="undecided">
        @if (a.undecided.length > 0) {
          <p class="notice"><strong>These steps are neither possible nor excluded.</strong> Nobody was looked for beyond them. They have no question to prepare, because the answer counts who would take them and does not name them.</p>
          <ul class="path">
            @for (d of doubts(); track $index) {
              <li data-testid="doubt">
                @if (step(d.step); as s) {
                  To {{ s }}
                } @else {
                  A step that this console does not know (<span class="code">{{ show(d.step) }}</span>), to
                }
                <bdi>{{ d.to }}</bdi>, which {{ d.by === 1 ? 'one' : d.by }} of those above, or the identity itself, would take.
                @if (d.reasons.length > 3) {
                  <details>
                    <summary>Not known, for {{ d.reasons.length }} reasons</summary>
                    <idv-coded-details [items]="d.reasons" [words]="meaning" />
                  </details>
                } @else {
                  Not known, because:
                  <idv-coded-details [items]="d.reasons" [words]="meaning" />
                }
              </li>
            }
          </ul>
        } @else {
          <p>No step is in doubt.</p>
        }
      </div>

      @if (r) {
        <h4>What nobody gains by becoming a role</h4>
        <idv-named-codes data-testid="of-the-session" [codes]="r.ofTheSession" [words]="session" />
      }

      <idv-list-end [parts]="a" />
    </section>
  `,
})
export class StepsAnswer {
  readonly answer = input.required<StepsEvaluation>();
  /** A question for a form of the page. Nothing is sent. */
  readonly prepare = output<Prepared>();
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);

  protected readonly show = visible;
  protected readonly meaning = listMeaning;
  protected readonly way = pathText;
  protected readonly session = sessionText;
  protected readonly step = stepName;
  protected readonly join = numbers;
  protected readonly opened = signal<ReadonlySet<number>>(new Set());
  protected readonly layer = computed(() => LAYER_TEXT[this.answer().layer] ?? `Layer ${this.answer().layer}`);
  protected readonly ofRole = computed(() => (this.answer().question.domain === KUBERNETES_DOMAIN ? null : (this.answer() as RoleStepsEvaluation)));
  protected readonly twoSteps = computed(() => (this.ofRole() === null ? 'running a pod as an account and impersonating one' : 'SET ROLE and granting itself a role that it administers'));
  protected readonly subject = computed(() => {
    const { subject } = this.answer().question;
    return visible(subject.kind === 'user' ? subject.name : subject.nativeId);
  });

  protected readonly rows = computed<Row[]>(() => {
    const lines: readonly (AccountStep | RoleStep)[] = this.answer().lines;
    const target = (l: AccountStep | RoleStep) =>
      visible(!isAccountStep(l) ? l.role.nativeId : l.account === null ? `any service account of namespace ${l.namespace}` : accountName(l.namespace, l.account));
    return lines.map((line, i) => {
      const chain: number[] = [];
      for (let at: number | null = i; at !== null; at = lines[at].before) {
        chain.unshift(at);
      }
      const open = new Map<string, Open>();
      chain.forEach((at, n) =>
        lines[at].residualConditions.forEach((condition) => {
          const key = JSON.stringify([condition.code, condition.detail]);
          const known = open.get(key) ?? { condition, steps: [] };
          known.steps.push(n + 1);
          open.set(key, known);
        }),
      );
      const from = line.before === null ? null : lines[line.before];
      return {
        number: i + 1,
        line,
        by: visible(isAccountStep(line) ? line.by : line.by.nativeId),
        example: from !== null && isAccountStep(from) && from.account === null ? visible(from.namespace) : null,
        to: target(line),
        chain: [this.subject(), ...chain.map((at) => target(lines[at]))],
        open: [...open.values()],
      };
    });
  });
  /** In the order of the core, by how many steps the chains have. */
  protected readonly groups = computed(() => {
    const out: { length: number; rows: Row[] }[] = [];
    for (const row of this.rows()) {
      const last = out.at(-1);
      if (last?.length === row.line.length) {
        last.rows.push(row);
      } else {
        out.push({ length: row.line.length, rows: [row] });
      }
    }
    return out;
  });
  protected readonly doubts = computed(() =>
    this.ofRole() === null
      ? (this.answer() as AccountStepsEvaluation).undecided.map((d) => ({
          ...d,
          to: visible(d.account === null ? `some service account of namespace ${d.namespace}, whichever` : accountName(d.namespace, d.account)),
        }))
      : (this.answer() as RoleStepsEvaluation).undecided.map((d) => ({ ...d, to: d.role === null ? 'a role that nobody can name: it could be any' : visible(d.role.nativeId) })),
  );
  /** What keeps "nobody" from being a conclusion. */
  protected readonly stillOpen = computed(() => {
    const { complete, undecided, subjectObserved } = this.answer();
    return [
      ...(complete ? [] : ['The list is not complete, for the reasons above.']),
      ...(undecided.length > 0 ? [`Steps in doubt, listed below: ${undecided.length}.`] : []),
      ...(subjectObserved ? [] : ['The identity was not observed, so nothing follows for a real one.']),
    ];
  });

  protected account(line: AccountStep | RoleStep): AccountStep | null {
    return isAccountStep(line) ? line : null;
  }

  /** undefined: not about a role. */
  protected superuser(line: AccountStep | RoleStep): boolean | null | undefined {
    return isAccountStep(line) ? undefined : line.superuser;
  }

  protected permission(line: AccountStep | RoleStep): Prepared | null {
    if (isAccountStep(line)) {
      const question = accountStepQuestion(this.answer().question.source, line);
      return question && { ask: 'permission', question };
    }
    const question = this.step(line.step) === null ? null : roleStepQuestion(line);
    return question && { ask: 'privilege', question };
  }

  protected noPermission(line: AccountStep | RoleStep): string {
    return this.step(line.step) === null
      ? 'No question about a permission is prepared, because this console does not know the step.'
      : 'No question about a permission is prepared: the core takes none about a membership in pg_database_owner, which a server does not allow.';
  }

  protected reached(line: AccountStep | RoleStep): Prepared | null {
    if (isAccountStep(line)) {
      return line.account === null ? null : { ask: 'reach', question: accountQuestion(this.answer().question.source, accountName(line.namespace, line.account)) };
    }
    const question = identityQuestion(line.role);
    return question && { ask: 'reach', question };
  }

  protected toggle(line: number, open: boolean): void {
    if (open) {
      this.opened.update((was) => new Set(was).add(line)); // stays when it is closed again: it is hidden then
    }
  }

  protected go(line: number): void {
    this.host.nativeElement.querySelector<HTMLElement>(`[data-line="${line}"]`)?.focus();
  }
}
