import { ChangeDetectionStrategy, Component, ElementRef, computed, linkedSignal, signal, viewChild } from '@angular/core';
import { pageResource } from '../auth/api-access';
import { AccessAnswer } from './access-answer';
import { ACCESS_CAPABILITIES_URL, evaluationRequest, isCapabilities, isEvaluation, isInverseEvaluation } from './access-api';
import { AccessCapabilities, AccessDomain, AccessEvaluation, AccessQuestion, InverseAccessEvaluation, InverseAccessQuestion } from './access.models';
import { AccessRefusalView } from './access-refusal';
import { leavesStepOpen, namesRelatedWay, verdict } from './access-text';
import { DIRECTORY_DOMAIN, DirectoryQuestion } from './directory-question';
import { InverseAnswer } from './inverse-answer';
import { KUBERNETES_DOMAIN, KubernetesQuestion } from './kubernetes-question';
import { POSTGRESQL_DOMAIN, PostgresqlQuestion } from './postgresql-question';

/** The domains this console has a form for. The API may offer others. */
const FORMS: ReadonlySet<string> = new Set([KUBERNETES_DOMAIN, POSTGRESQL_DOMAIN, DIRECTORY_DOMAIN]);

function askable(d: AccessDomain): boolean {
  return FORMS.has(d.domain) && d.questions.includes('forward');
}

/**
 * Access questions (M2-12): "can this subject do this?" and "who can do this?", answered by the core's evaluators (M2-11). The page adds no
 * conclusion. The question and its answer live in this component only: not in the address, the history, the browser's
 * storage or a log, and they go when the page is left, the session ends or the API refuses it.
 */
@Component({
  selector: 'idv-access-page',
  imports: [AccessAnswer, AccessRefusalView, DirectoryQuestion, InverseAnswer, KubernetesQuestion, PostgresqlQuestion],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 #heading tabindex="-1">Access</h2>
    <p class="hint">
      Ask whether a subject can do something{{ invertible() ? ', or who can,' : ',' }} according to the observed data. The answer says what the evaluator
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
            <p data-testid="domain-name">Domain {{ d.domain }}, evaluator version {{ d.evaluatorVersion }}</p>
            @if (d.sources.length === 0) {
              <p data-testid="no-source">No source of this domain is configured or was read, so there is nothing to ask about. This says nothing about access.</p>
            } @else {
              @if (invertible()) {
                <fieldset (change)="edited.set(true)">
                  <legend>Ask</legend>
                  <label class="choice"><input type="radio" value="forward" [checked]="!inverse()" (change)="inverse.set(false)" data-testid="ask-forward" /> whether one subject has the access</label>
                  <label class="choice"><input type="radio" value="inverse" [checked]="inverse()" (change)="inverse.set(true)" data-testid="ask-inverse" /> who has the access</label>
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
              @if (d.domain === postgresql) {
                <idv-postgresql-question [domain]="d" [inverse]="inverse()" [busy]="evaluation.isLoading()" (ask)="ask($event)" (edited)="edited.set(true)" />
              } @else if (d.domain === directory) {
                <idv-directory-question [domain]="d" [inverse]="inverse()" [busy]="evaluation.isLoading()" (ask)="ask($event)" (edited)="edited.set(true)" />
              } @else {
                <idv-kubernetes-question [domain]="d" [inverse]="inverse()" [busy]="evaluation.isLoading()" (ask)="ask($event)" (edited)="edited.set(true)" />
              }
            }
          } @else {
            <p data-testid="no-domain">The core offers no domain that this console can ask about.</p>
          }
          @if (others().length > 0) {
            <p class="hint" data-testid="other-domains">Offered by the core, but not yet available in this console: {{ others().join(', ') }}.</p>
          }
        </section>

        <p class="visually-hidden" role="status" data-testid="announcement">{{ announcement() }}</p>
        @if (evaluation.isLoading()) {
          <p data-testid="evaluating">Evaluating… <button type="button" data-testid="cancel" (click)="cancel()">Cancel</button></p>
        } @else if (evaluationPage.error(); as error) {
          <idv-access-refusal [error]="error" (retry)="again()" />
        } @else if (cancelled()) {
          <p class="notice" data-testid="cancelled">
            Cancelled: there is no answer. The core may still be finishing the evaluation, and until then it refuses another one.
          </p>
        } @else if (evaluation.hasValue()) {
          @if (inverseAnswer(); as a) {
            @if (edited()) {
              <p class="notice" data-testid="edited">The form has changed since this answer. The answer is about the question it repeats.</p>
            }
            <idv-inverse-answer [answer]="a" [unmodelledPaths]="unmodelledPaths()" [steps]="steps()" />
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
  protected readonly postgresql = POSTGRESQL_DOMAIN;
  protected readonly directory = DIRECTORY_DOMAIN;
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
  /** Stays as chosen while the question can be asked, in another domain too, and starts again from one subject after that. */
  protected readonly inverse = linkedSignal<boolean, boolean>({ source: () => this.invertible(), computation: () => false });

  /** The button that was pressed goes away with the state it belongs to: the focus moves on instead of being lost. */
  private readonly kubernetes = viewChild(KubernetesQuestion);
  private readonly postgresqlForm = viewChild(PostgresqlQuestion);
  private readonly directoryForm = viewChild(DirectoryQuestion);
  private readonly form = computed(() => this.kubernetes() ?? this.postgresqlForm() ?? this.directoryForm());
  private readonly heading = viewChild.required<ElementRef<HTMLElement>>('heading');

  private readonly question = signal<AccessQuestion | InverseAccessQuestion | null>(null);
  protected readonly cancelled = signal(false);
  protected readonly edited = signal(false);
  /** A new question, or a cancellation, withdraws the request in flight: a late answer is never shown. */
  protected readonly evaluationPage = pageResource<AccessEvaluation | InverseAccessEvaluation>(() => {
    const q = this.question();
    return q === null ? undefined : evaluationRequest(q);
  });
  protected readonly evaluation = this.evaluationPage.resource;

  /** The answer to show: none while evaluating, after a refusal, or if it is not one the console can present in full. */
  private readonly received = computed(() => (this.evaluationPage.error() === undefined && this.evaluation.hasValue() ? this.evaluation.value() : null));
  private readonly askedWho = computed(() => this.question()?.format === 'inverse-access-question/1');
  protected readonly answer = computed(() => {
    const value = this.received();
    return !this.askedWho() && isEvaluation(value) ? value : null;
  });
  protected readonly inverseAnswer = computed(() => {
    const value = this.received();
    return this.askedWho() && isInverseEvaluation(value) ? value : null;
  });

  private readonly answeredDomain = computed(() => {
    const asked = (this.answer() ?? this.inverseAnswer())?.question.domain;
    return this.domains().find((d) => d.domain === asked);
  });
  protected readonly unmodelledPaths = computed(() => this.answeredDomain()?.unmodelledPaths ?? []);
  protected readonly steps = computed(() => this.answeredDomain()?.steps ?? []);
  protected readonly announcement = computed(() => {
    if (this.evaluation.isLoading()) {
      return 'Evaluating';
    }
    if (this.cancelled()) {
      return 'Cancelled: there is no answer';
    }
    const who = this.inverseAnswer();
    if (who !== null) {
      return `Answer: ${who.counts.CONFIRMED} confirmed, ${who.counts.UNKNOWN} not determinable${who.counts.NOT_EVALUATED > 0 ? `, ${who.counts.NOT_EVALUATED} not evaluated` : ''}${who.subjectSet.enumerable ? '' : '. Somebody who is not listed may have the access too'}`;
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

  protected choose(event: Event): void {
    const name = (event.target as HTMLSelectElement).value;
    this.domain.set(this.forms().find((d) => d.domain === name));
    this.edited.set(true);
  }

  protected ask(question: AccessQuestion | InverseAccessQuestion): void {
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
