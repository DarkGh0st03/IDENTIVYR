import { ChangeDetectionStrategy, Component, ElementRef, computed, effect, linkedSignal, inject, signal, untracked, viewChild } from '@angular/core';
import { pageResource } from '../auth/api-access';
import { AccessAnswer } from './access-answer';
import { ACCESS_CAPABILITIES_URL, evaluationRequest, isCapabilities, isEvaluation, isInverseEvaluation, isReachEvaluation, isRowEvaluation } from './access-api';
import { AccessHandover } from './access-handover';
import { AccessCapabilities, AccessDomain, AccessEvaluation, AccessQuestion, InverseAccessEvaluation, InverseAccessQuestion, ReachEvaluation, ListCapability, ReachQuestion, RowAccessEvaluation } from './access.models';
import { AccessRefusalView } from './access-refusal';
import { leavesStepOpen, namesRelatedWay, verdict } from './access-text';
import { DIRECTORY_DOMAIN, DirectoryQuestion } from './directory-question';
import { IdentityQuestionForm } from './identity-question';
import { InverseAnswer } from './inverse-answer';
import { KUBERNETES_DOMAIN, KubernetesQuestion } from './kubernetes-question';
import { isMembershipReach, isRoleReach, isSteps } from './lists-api';
import { ListQuestion, MembershipReachEvaluation, MembershipReachQuestion, RoleReachEvaluation, RoleReachQuestion, StepsEvaluation } from './lists.models';
import { Prepared } from './lists-prepare';
import { MembershipAnswer } from './membership-answer';
import { POSTGRESQL_DOMAIN, PostgresqlQuestion } from './postgresql-question';
import { ReachAnswer } from './reach-answer';
import { ReachQuestionForm } from './reach-question';
import { RoleAnswer } from './role-answer';
import { RowsAnswer } from './rows-answer';
import { RowsQuestion, offersRows } from './rows-question';
import { ROWS_DOMAIN, rowVerdict } from './rows-text';
import { StepsAnswer } from './steps-answer';

/** The domains of a list that the console has a form and a page for; null: the core has no such list, or one of a format the console does not know. */
function offered(list: ListCapability | undefined, question: string, evaluation: string, ...known: string[]): string[] | null {
  return list?.questionFormat === question && list.evaluationFormat === evaluation ? list.domains.filter((d) => known.includes(d)) : null;
}

/** The domains this console has a form for. The API may offer others. */
const FORMS: ReadonlySet<string> = new Set([KUBERNETES_DOMAIN, POSTGRESQL_DOMAIN, DIRECTORY_DOMAIN]);

function askable(d: AccessDomain): boolean {
  return (FORMS.has(d.domain) || offersRows(d)) && d.questions.includes('forward');
}

type Question = AccessQuestion | InverseAccessQuestion | ReachQuestion | ListQuestion;
type Mode = 'forward' | 'inverse' | 'reach' | 'steps';

/** What the choices about one identity are called: each domain has its own word for what it lists. */
const REACH_LABEL: Readonly<Record<string, string>> = {
  [KUBERNETES_DOMAIN]: 'what one service account reaches',
  [POSTGRESQL_DOMAIN]: 'what one role reaches',
  [DIRECTORY_DOMAIN]: 'which groups one account, computer or group is in',
};
const STEPS_LABEL: Readonly<Record<string, string>> = {
  [KUBERNETES_DOMAIN]: 'whom one service account could become, step after step',
  [POSTGRESQL_DOMAIN]: 'whom one role could become, step after step',
};

/** What a prepared question is about, and the domain that takes it where the question does not name one. */
const ABOUT: Readonly<Record<Prepared['ask'], string>> = {
  permission: 'one permission of this list', privilege: 'one privilege from this list', group: 'one group of this list',
  reach: 'what one identity of this list reaches', steps: 'whom one identity of this list could become',
};
const DOMAIN_OF: Readonly<Partial<Record<Prepared['ask'], string>>> = { permission: KUBERNETES_DOMAIN, privilege: POSTGRESQL_DOMAIN, group: DIRECTORY_DOMAIN };

/**
 * Access questions (M2-12): "can this subject do this?", "who can do this?", "what does this identity reach?" and "whom could it become?", answered by the core's evaluators (M2-11). The page adds no
 * conclusion. The question and its answer live in this component only: not in the address, the history, the browser's
 * storage or a log, and they go when the page is left, the session ends or the API refuses it.
 */
@Component({
  selector: 'idv-access-page',
  imports: [AccessAnswer, AccessRefusalView, DirectoryQuestion, IdentityQuestionForm, InverseAnswer, KubernetesQuestion, MembershipAnswer, PostgresqlQuestion, ReachAnswer, ReachQuestionForm, RoleAnswer, RowsAnswer, RowsQuestion, StepsAnswer],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 #heading tabindex="-1">Access</h2>
    <p class="hint">
      Ask whether a subject can do something{{ invertible() ? ', or who can,' : ',' }}{{ reachable() ? ' or what one account reaches,' : '' }}{{ steppable() ? ' or whom one could become,' : '' }} according to the observed data. The answer says what the evaluator
      knows, what it does not know, and why. The question is not saved.
    </p>
    @if (capabilitiesPage.error(); as error) {
      <idv-access-refusal [error]="error" (retry)="reload()" />
    } @else if (capabilities.hasValue()) {
      @if (!known()) {
        <div class="alert" role="alert" data-testid="unknown-format">
          <strong>Unexpected response</strong>
          <p>The core describes its access questions in a format this console does not know. No question can be asked.</p>
        </div>
      } @else {
        <section class="panel" aria-labelledby="question-heading">
          <h3 id="question-heading">Question</h3>
          @if (forms().length > 1) {
            <div class="filters"><label for="access-domain">
              Domain
              <select id="access-domain" data-testid="domain" (change)="choose($event)">
                @for (d of forms(); track d.domain) {
                  <option [value]="d.domain" [selected]="d.domain === domain()?.domain">{{ d.domain }}</option>
                }
              </select>
            </label></div>
          }
          @if (domain(); as d) {
            <p data-testid="domain-name">Domain {{ d.domain }}, evaluator version {{ version(d) }}</p>
            @if (d.sources.length === 0) {
              <p data-testid="no-source">No source of this domain is configured or was read, so there is nothing to ask about. This says nothing about access.</p>
            } @else {
              @if (modes().length > 1) {
                <fieldset (change)="change()">
                  <legend>Ask</legend>
                  <label class="choice"><input type="radio" value="forward" [checked]="mode() === 'forward'" (change)="mode.set('forward')" data-testid="ask-forward" /> whether one subject has the access</label>
                  @if (invertible()) {
                    <label class="choice"><input type="radio" value="inverse" [checked]="inverse()" (change)="mode.set('inverse')" data-testid="ask-inverse" /> who has the access</label>
                  }
                  @if (reachable()) {
                    <label class="choice"><input type="radio" value="reach" [checked]="mode() === 'reach'" (change)="mode.set('reach')" data-testid="ask-reach" /> {{ reachLabel(d) }}</label>
                  }
                  @if (steppable()) {
                    <label class="choice"><input type="radio" value="steps" [checked]="mode() === 'steps'" (change)="mode.set('steps')" data-testid="ask-steps" /> {{ stepsLabel(d) }}</label>
                  }
                </fieldset>
                @if (inverse()) {
                  <p class="hint" data-testid="inverse-hint">
                    The core evaluates every subject it knows, one by one, and answers nobody else meanwhile. This can take much longer than a question about one subject.
                    @if (most(); as m) {
                      With more than {{ m }} subjects it refuses the question.
                    }
                  </p>
                }
              }
              @if (reachElsewhere()) {
                <p class="hint" data-testid="reach-not-here">What one account reaches cannot be asked for this domain yet. This says nothing about what its accounts reach.</p>
              }
              @if (stepsNotComputed()) {
                <p class="hint" data-testid="steps-not-here">
                  Whom an account could become is not computed for a directory. Nobody looks for delegations, the access control lists of directory objects, the reset of a password, the
                  writing of member, or Kerberos delegation. This does not mean that there are none.
                </p>
              }
              @if (mode() === 'steps' || (mode() === 'reach' && d.domain !== kubernetesDomain)) {
                <idv-identity-question [domain]="d" [asks]="mode() === 'steps' ? 'steps' : 'reach'" [busy]="evaluation.isLoading()" (ask)="ask($event)" (edited)="change()" />
              } @else if (mode() === 'reach') {
                <idv-reach-question [domain]="d" [busy]="evaluation.isLoading()" (ask)="ask($event)" (edited)="change()" />
              } @else if (d.domain === postgresql) {
                <idv-postgresql-question [domain]="d" [inverse]="inverse()" [busy]="evaluation.isLoading()" (ask)="ask($event)" (edited)="change()" />
              } @else if (d.domain === rows) {
                <idv-rows-question [domain]="d" [busy]="evaluation.isLoading()" (ask)="ask($event)" (edited)="change()" />
              } @else if (d.domain === directory) {
                <idv-directory-question [domain]="d" [inverse]="inverse()" [busy]="evaluation.isLoading()" (ask)="ask($event)" (edited)="change()" />
              } @else {
                <idv-kubernetes-question [domain]="d" [inverse]="inverse()" [busy]="evaluation.isLoading()" (ask)="ask($event)" (edited)="change()" />
              }
            }
          } @else {
            <p data-testid="no-domain">The core offers no domain that this console can ask about.</p>
          }
          @if (others().length > 0) {
            <p class="hint" data-testid="other-domains">Offered by the core, but not yet available in this console: {{ others().join(', ') }}.</p>
          }
        </section>

        @if (handedOver(); as what) {
          <p class="notice" data-testid="handed-over">{{ what }}</p>
        }
        <p class="visually-hidden" role="status" data-testid="announcement">{{ announcement() }}</p>
        @if (evaluation.isLoading()) {
          <p data-testid="evaluating">Evaluating… <button type="button" data-testid="cancel" (click)="cancel()">Cancel</button></p>
        } @else if (evaluationPage.error(); as error) {
          <idv-access-refusal [error]="error" [domain]="question()?.domain" (retry)="again()" />
        } @else if (cancelled()) {
          <p class="notice" data-testid="cancelled">
            Cancelled: there is no answer. The core may still be finishing the evaluation, and until then it refuses another one.
          </p>
        } @else if (evaluation.hasValue()) {
          @if (prepared()) {
            <p class="notice" data-testid="prepared">
              The form holds a question about {{ prepared() }}. Nothing was sent. The list stays until you press Ask, and then the answer replaces it.
            </p>
          }
          @if (inverseAnswer(); as a) {
            @if (edited()) {
              <p class="notice" data-testid="edited">The form has changed since this answer. The answer is about the question it repeats.</p>
            }
            <idv-inverse-answer [answer]="a" [unmodelledPaths]="unmodelledPaths()" [steps]="steps()" />
          } @else if (reachAnswer(); as a) {
            @if (edited()) {
              <p class="notice" data-testid="edited">The form has changed since this answer. The answer is about the question it repeats.</p>
            }
            <idv-reach-answer [answer]="a" (prepare)="hold({ ask: 'permission', question: $event })" />
          } @else if (roleAnswer(); as a) {
            @if (edited()) {
              <p class="notice" data-testid="edited">The form has changed since this answer. The answer is about the question it repeats.</p>
            }
            <idv-role-answer [answer]="a" (prepare)="hold($event)" />
          } @else if (membershipAnswer(); as a) {
            @if (edited()) {
              <p class="notice" data-testid="edited">The form has changed since this answer. The answer is about the question it repeats.</p>
            }
            <idv-membership-answer [answer]="a" (prepare)="hold($event)" />
          } @else if (stepsAnswer(); as a) {
            @if (edited()) {
              <p class="notice" data-testid="edited">The form has changed since this answer. The answer is about the question it repeats.</p>
            }
            <idv-steps-answer [answer]="a" (prepare)="hold($event)" />
          } @else if (rowsAnswer(); as a) {
            @if (edited()) {
              <p class="notice" data-testid="edited">The form has changed since this answer. The answer is about the question it repeats.</p>
            }
            <idv-rows-answer [answer]="a" [unmodelledPaths]="unmodelledPaths()" />
          } @else if (answer(); as a) {
            @if (edited()) {
              <p class="notice" data-testid="edited">The form has changed since this answer. The answer is about the question it repeats.</p>
            }
            <idv-access-answer [answer]="a" [unmodelledPaths]="unmodelledPaths()" />
          } @else {
            <div class="alert" role="alert" data-testid="unknown-format">
              <strong>Unexpected response</strong>
              <p>The core answered in a form this console does not know. Conclude nothing from it.</p>
            </div>
          }
        }
      }
    } @else {
      <p data-testid="loading">Loading what can be asked…</p>
    }
  `,
})
export class AccessPage {
  protected readonly kubernetesDomain = KUBERNETES_DOMAIN;
  protected readonly postgresql = POSTGRESQL_DOMAIN;
  protected readonly directory = DIRECTORY_DOMAIN;
  protected readonly rows = ROWS_DOMAIN;
  protected readonly capabilitiesPage = pageResource<AccessCapabilities>(() => ACCESS_CAPABILITIES_URL);
  protected readonly capabilities = this.capabilitiesPage.resource;
  protected readonly known = computed(() => this.capabilities.hasValue() && isCapabilities(this.capabilities.value()));
  private readonly domains = computed(() => (this.capabilities.hasValue() && this.known() ? this.capabilities.value().domains : []));
  protected readonly forms = computed(() => this.domains().filter(askable));
  protected readonly others = computed(() => this.domains().filter((d) => !askable(d)).map((d) => d.domain));
  /** Opens on a domain that has something to ask about, if there is one. */
  protected readonly domain = linkedSignal<readonly AccessDomain[], AccessDomain | undefined>({
    source: () => this.forms(),
    computation: (forms, previous) => forms.find((d) => d.domain === previous?.value?.domain) ?? forms.find((d) => d.sources.length > 0) ?? forms[0],
  });

  /** Whether the core answers "who has this access?" for this domain, in the formats the console knows. */
  protected readonly invertible = computed(() => {
    const c = this.capabilities.hasValue() && this.known() ? this.capabilities.value() : null;
    return c?.inverseQuestionFormat === 'inverse-access-question/1' && c.inverseEvaluationFormat === 'inverse-access-evaluation/1' &&
      (this.domain()?.questions.includes('inverse') ?? false);
  });
  protected readonly most = computed(() => (this.capabilities.hasValue() ? this.capabilities.value().maxInverseCandidates : undefined));
  /** The domains that answer "what does this identity reach?", in the formats the console knows; null: a core without it. */
  private readonly reaching = computed(() => {
    const c = this.capabilities.hasValue() && this.known() ? this.capabilities.value() : undefined;
    const question = 'access-reach-question/1';
    const lists = [
      offered(c?.reach, question, 'access-reach-evaluation/1', KUBERNETES_DOMAIN),
      offered(c?.roleReach, question, 'role-reach-evaluation/1', POSTGRESQL_DOMAIN),
      offered(c?.membershipReach, question, 'membership-reach-evaluation/1', DIRECTORY_DOMAIN),
    ].filter((d) => d !== null);
    return lists.length === 0 ? null : lists.flat();
  });
  protected readonly reachable = computed(() => this.reaching()?.includes(this.domain()?.domain ?? '') ?? false);
  protected readonly reachElsewhere = computed(() => this.reaching() !== null && !this.reachable());
  /** The same for "whom could this identity become?". */
  private readonly stepping = computed(() => {
    const steps = this.capabilities.hasValue() && this.known() ? this.capabilities.value().steps : undefined;
    return offered(steps, 'access-steps-question/1', 'access-steps-evaluation/1', KUBERNETES_DOMAIN, POSTGRESQL_DOMAIN);
  });
  protected readonly steppable = computed(() => this.stepping()?.includes(this.domain()?.domain ?? '') ?? false);
  protected readonly stepsNotComputed = computed(() => this.stepping() !== null && !this.steppable() && this.domain()?.domain === DIRECTORY_DOMAIN);
  protected readonly modes = computed<Mode[]>(() => [
    'forward',
    ...(this.invertible() ? (['inverse'] as const) : []),
    ...(this.reachable() ? (['reach'] as const) : []),
    ...(this.steppable() ? (['steps'] as const) : []),
  ]);
  /** Stays as chosen while the question can be asked, in another domain too, and starts again from one subject after that. */
  protected readonly mode = linkedSignal<Mode[], Mode>({
    source: () => this.modes(),
    computation: (modes, previous) => (previous !== undefined && modes.includes(previous.value) ? previous.value : 'forward'),
  });
  protected readonly inverse = computed(() => this.mode() === 'inverse');

  /** The button that was pressed goes away with the state it belongs to: the focus moves on instead of being lost. */
  private readonly kubernetes = viewChild(KubernetesQuestion);
  private readonly postgresqlForm = viewChild(PostgresqlQuestion);
  private readonly directoryForm = viewChild(DirectoryQuestion);
  private readonly rowsForm = viewChild(RowsQuestion);
  private readonly reachForm = viewChild(ReachQuestionForm);
  private readonly identityForm = viewChild(IdentityQuestionForm);
  private readonly form = computed(() => this.identityForm() ?? this.kubernetes() ?? this.postgresqlForm() ?? this.directoryForm() ?? this.rowsForm() ?? this.reachForm());
  private readonly heading = viewChild.required<ElementRef<HTMLElement>>('heading');

  protected readonly question = signal<Question | null>(null);
  protected readonly cancelled = signal(false);
  protected readonly edited = signal(false);
  /** A question that waits for the form, which may have to be made first. */
  private readonly waiting = signal<Prepared | null>(null);
  /** What the form was filled with, in the words of the page. Empty: it was not. */
  protected readonly prepared = signal('');
  /** The identity that another page brought, or why it could not be put in a form. */
  protected readonly handedOver = signal('');
  /** A new question, or a cancellation, withdraws the request in flight: a late answer is never shown. */
  protected readonly evaluationPage = pageResource<AccessEvaluation | InverseAccessEvaluation | ReachEvaluation | RoleReachEvaluation | MembershipReachEvaluation | StepsEvaluation | RowAccessEvaluation>(() => {
    const q = this.question();
    return q === null ? undefined : evaluationRequest(q);
  });
  protected readonly evaluation = this.evaluationPage.resource;

  /** The answer to show: none while evaluating, after a refusal, or if it is not one the console can present in full. */
  private readonly received = computed(() => (this.evaluationPage.error() === undefined && this.evaluation.hasValue() ? this.evaluation.value() : null));
  private readonly askedWho = computed(() => this.question()?.format === 'inverse-access-question/1');
  /** A question about an identity as a whole: its answer is none of those about one access. */
  private readonly askedList = computed(() => {
    const q = this.question();
    return q?.format === 'access-reach-question/1' || q?.format === 'access-steps-question/1' ? q : null;
  });
  private readonly askedRows = computed(() => this.question()?.domain === ROWS_DOMAIN);
  protected readonly answer = computed(() => {
    const value = this.received();
    return !this.askedWho() && !this.askedRows() && this.askedList() === null && isEvaluation(value) ? value : null;
  });
  protected readonly rowsAnswer = computed(() => {
    const value = this.received();
    return this.askedRows() && isRowEvaluation(value) ? value : null;
  });
  protected readonly inverseAnswer = computed(() => {
    const value = this.received();
    return this.askedWho() && isInverseEvaluation(value) ? value : null;
  });
  protected readonly reachAnswer = computed(() => {
    const value = this.received();
    const asked = this.askedList();
    return asked?.domain === KUBERNETES_DOMAIN && asked.format === 'access-reach-question/1' && isReachEvaluation(value, asked as ReachQuestion) ? value : null;
  });
  protected readonly roleAnswer = computed(() => {
    const value = this.received();
    const asked = this.askedList();
    return asked?.domain === POSTGRESQL_DOMAIN && asked.format === 'access-reach-question/1' && isRoleReach(value, asked as RoleReachQuestion) ? value : null;
  });
  protected readonly membershipAnswer = computed(() => {
    const value = this.received();
    const asked = this.askedList();
    return asked?.domain === DIRECTORY_DOMAIN && asked.format === 'access-reach-question/1' && isMembershipReach(value, asked as MembershipReachQuestion) ? value : null;
  });
  protected readonly stepsAnswer = computed(() => {
    const value = this.received();
    const asked = this.askedList();
    return asked?.format === 'access-steps-question/1' && isSteps(value, asked) ? value : null;
  });

  private readonly answeredDomain = computed(() => {
    const asked = (this.answer() ?? this.inverseAnswer() ?? this.rowsAnswer())?.question.domain;
    return this.domains().find((d) => d.domain === asked);
  });
  protected readonly unmodelledPaths = computed(() => this.answeredDomain()?.unmodelledPaths ?? []);
  protected readonly steps = computed(() => this.answeredDomain()?.steps ?? []);
  protected readonly announcement = computed(() => {
    if (this.evaluation.isLoading()) {
      return 'Evaluating';
    }
    if (this.prepared() !== '') {
      return 'The form holds the question. Nothing was sent, and the list is still there';
    }
    if (this.handedOver() !== '') {
      return this.handedOver();
    }
    if (this.cancelled()) {
      return 'Cancelled: there is no answer';
    }
    const who = this.inverseAnswer();
    if (who !== null) {
      return `Answer: ${who.counts.CONFIRMED} confirmed, ${who.counts.UNKNOWN} not determinable${who.counts.NOT_EVALUATED > 0 ? `, ${who.counts.NOT_EVALUATED} not evaluated` : ''}${who.subjectSet.enumerable ? '' : '. Somebody who is not listed may have the access too'}`;
    }
    const reach = this.reachAnswer();
    if (reach !== null) {
      const n = reach.counts;
      return `Answer: ${n.CONFIRMED} ${n.CONFIRMED === 1 ? 'rule gives' : 'rules give'} access, ${n.UNKNOWN} cannot be determined${reach.complete ? '' : '. The list is not complete: the account may reach more'}${reach.subjectObserved ? '' : '. The account was not observed'}`;
    }
    const list = this.listAnnouncement();
    if (list !== null) {
      return list;
    }
    const rows = this.rowsAnswer();
    if (rows !== null) {
      return `Answer about the rows: ${rowVerdict(rows).title}`;
    }
    const answer = this.answer();
    if (answer === null) {
      return '';
    }
    const account = answer.association ? '. This is about one account of the person' : '';
    const way = namesRelatedWay(answer) ? '. The core names another way to it' : '';
    const step = leavesStepOpen(answer) ? '. The core could not tell whether the subject could take the access itself' : '';
    return `Answer: ${verdict(answer).title}${account}${way}${step}`;
  });

  /** What a list about an identity is, for who hears it: first what it can lack. */
  private listAnnouncement(): string | null {
    const unseen = (observed: boolean) => (observed ? '' : '. The identity was not observed');
    const role = this.roleAnswer();
    if (role !== null) {
      const held = role.lines.flatMap((l) => l.privileges);
      const open = held.filter((p) => p.outcome === 'UNKNOWN').length;
      return `Answer: ${role.superuser === true ? 'a superuser, with every privilege' : `${held.length - open} ${held.length - open === 1 ? 'privilege' : 'privileges'} on single objects, ${open} not determinable, ${role.everywhere.length} by rules for every object of a type`}${role.complete ? '' : '. The list is not complete: the role may have more'}${unseen(role.subjectObserved)}`;
    }
    const groups = this.membershipAnswer();
    if (groups !== null) {
      const member = groups.lines.filter((l) => l.outcome === 'CONFIRMED').length;
      return `Answer: in ${member} ${member === 1 ? 'group' : 'groups'}, ${groups.groups.undecided} not determinable. What the groups permit was not observed${unseen(groups.subjectObserved)}`;
    }
    const steps = this.stepsAnswer();
    if (steps !== null) {
      const superuser = 'superuser' in steps && steps.superuser === true ? '. The role is a superuser already' : 'reachesSuperuser' in steps && steps.reachesSuperuser ? '. A superuser is among them' : '';
      return `Answer: ${steps.lines.length} possible, not tried, ${steps.undecided.length} in doubt${superuser}${steps.complete ? '' : '. The list is not complete'}${unseen(steps.subjectObserved)}`;
    }
    return null;
  }

  constructor() {
    const handover = inject(AccessHandover);
    const brought = signal(untracked(() => handover.take()));
    effect(() => {
      const from = brought();
      if (from !== null && handover.over()) {
        brought.set(null); // the session that brought it no longer holds
      } else if (from !== null && this.known()) {
        untracked(() => {
          brought.set(null);
          this.receive(from);
        });
      }
    });
    effect(() => {
      const waiting = this.waiting();
      if (waiting !== null && this.fill(waiting)) {
        untracked(() => {
          this.waiting.set(null);
          if (this.prepared() !== '') {
            this.form()?.focusAsk(); // the control that was pressed can be far below; after a navigation the focus is on the heading
          }
        });
      }
    });
  }

  /** Puts a question in the form that takes it, once that form is there. */
  private fill(waiting: Prepared): boolean {
    const forms = {
      permission: this.kubernetes(), privilege: this.postgresqlForm(), group: this.directoryForm(),
      identity: waiting.ask === 'reach' && waiting.question.domain === KUBERNETES_DOMAIN ? this.reachForm() : this.identityForm(),
    };
    return untracked(() => {
      switch (waiting.ask) {
        case 'permission':
          forms.permission?.fill(waiting.question);
          return forms.permission !== undefined;
        case 'privilege':
          forms.privilege?.fill(waiting.question);
          return forms.privilege !== undefined;
        case 'group':
          forms.group?.fill(waiting.question);
          return forms.group !== undefined;
        default:
          forms.identity?.fill(waiting.question);
          return forms.identity !== undefined;
      }
    });
  }

  protected reachLabel(d: AccessDomain): string {
    return REACH_LABEL[d.domain];
  }

  protected stepsLabel(d: AccessDomain): string {
    return STEPS_LABEL[d.domain];
  }

  /** One version, or that of each layer. */
  protected version(d: AccessDomain): string {
    return d.evaluatorVersion ?? (d.evaluators ?? []).map((e) => `${e.evaluatorVersion} (${e.evaluator})`).join(', ');
  }

  protected choose(event: Event): void {
    const name = (event.target as HTMLSelectElement).value;
    this.domain.set(this.forms().find((d) => d.domain === name));
    this.change();
  }

  /** The form is no longer what was asked, nor what was prepared. */
  protected change(): void {
    this.edited.set(true);
    this.prepared.set('');
    this.handedOver.set('');
  }

  /** Puts a question that an answer prepares in its form. Whether to ask is the administrator's: nothing is sent. */
  protected hold(prepared: Prepared): void {
    if (this.place(prepared)) {
      this.prepared.set(ABOUT[prepared.ask]);
      this.handedOver.set('');
    }
  }

  /** The identity that another page brought. If the core of now has no such question for it, the page says so instead of an empty form. */
  private receive(prepared: Prepared): void {
    this.handedOver.set(
      this.place(prepared)
        ? 'The form holds a question about the identity of the page you came from. Nothing was sent: press Ask to send it.'
        : 'The question about the identity of the page you came from cannot be asked: the core does not offer it for that source. This says nothing about the identity.',
    );
  }

  /** Chooses the domain and the question. false: they are not offered, and nothing changes. */
  private place(prepared: Prepared): boolean {
    const name = DOMAIN_OF[prepared.ask] ?? (prepared as { question: { domain: string } }).question.domain;
    const domain = this.forms().find((d) => d.domain === name);
    if (domain === undefined || !domain.sources.includes(prepared.question.source)) {
      return false;
    }
    const before = this.domain();
    const mode = prepared.ask === 'reach' || prepared.ask === 'steps' ? prepared.ask : 'forward';
    this.domain.set(domain);
    if (!this.modes().includes(mode)) {
      this.domain.set(before);
      return false;
    }
    this.mode.set(mode);
    this.waiting.set(prepared);
    return true;
  }

  protected ask(question: Question): void {
    this.prepared.set('');
    this.handedOver.set('');
    this.cancelled.set(false);
    this.edited.set(false);
    this.question.set(question); // a new object each time: the same question is evaluated again
  }

  protected cancel(): void {
    this.question.set(null);
    this.cancelled.set(true);
    this.form()?.focusAsk();
  }

  protected again(): void {
    this.evaluationPage.retry();
    this.form()?.focusAsk();
  }

  protected reload(): void {
    this.capabilitiesPage.retry();
    this.heading().nativeElement.focus();
  }
}
