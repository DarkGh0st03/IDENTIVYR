import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { AccessEvaluation, CodedDetail, CoverageEntry, EntityRef, PathStep, QuestionValue } from './access.models';
import { FIELD_TEXT, LAYER_TEXT, STEP_KIND_TEXT, codeMeaning, detailMeaning, leavesStepOpen, namesRelatedWay, stepText, unmodelledText, verdict, visible } from './access-text';

/** A native reference: source, type and id as the API gives them. There is no display name to show. */
@Component({
  selector: 'idv-access-ref',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<bdi class="ref"
    ><span class="ref-source">{{ show(ref().source) }}</span><span class="ref-sep"> / </span><span class="ref-type">{{ show(ref().type) }}</span>&ngsp;
    <span class="ref-id">{{ show(ref().nativeId) }}</span></bdi
  >`,
})
export class AccessRef {
  readonly ref = input.required<EntityRef>();
  protected readonly show = visible;
}

/** Codes with their meaning and what each is about, one entry for each code. A code without a meaning is shown as it is. */
@Component({
  selector: 'idv-coded-details',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <ul class="coded">
      @for (g of groups(); track g.code) {
        <li>
          {{ words()(g.code) ?? 'The console has no explanation of this code.' }} <span class="code">{{ show(g.code) }}</span>
          @if (g.details.length > 0) {
            <ul>
              @for (d of g.details; track $index) {
                <li>
                  @if (detail(g.code, d); as m) {
                    {{ m }}
                  }
                  <bdi class="ref-id">{{ show(d) }}</bdi>
                </li>
              }
            </ul>
          }
        </li>
      }
    </ul>
  `,
})
export class CodedDetails {
  readonly items = input.required<readonly CodedDetail[]>();
  /** For an answer in which a code means something of its own. */
  readonly words = input<(code: string) => string | null>(codeMeaning);
  protected readonly show = visible;
  protected readonly detail = detailMeaning;
  protected readonly groups = computed(() => {
    const byCode = new Map<string, string[]>();
    for (const { code, detail } of this.items()) {
      const details = byCode.get(code) ?? [];
      if (detail) {
        details.push(detail);
      }
      byCode.set(code, details);
    }
    return [...byCode].map(([code, details]) => ({ code, details }));
  });
}

/** The steps of a derivation, in order. */
@Component({
  selector: 'idv-access-path',
  imports: [AccessRef],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <ol class="path" data-testid="path">
      @for (s of steps(); track $index) {
        <li>
          @if (potential() && s.kind === 'IDENTITY_SWITCH') {
            <p data-testid="step">
              <strong>The step, which nobody saw:</strong>
              {{ step(s.name) ? 'the subject would have to ' + step(s.name) + '.' : 'the console has no explanation of this step.' }}
            </p>
          }
          <idv-access-ref [ref]="s.from" />
          <span aria-hidden="true"> → </span><span class="visually-hidden"> to </span>
          <idv-access-ref [ref]="s.to" />
          <div>
            <span class="muted">{{ stepKind(s.kind) }}:</span>&ngsp;<span class="code">{{ show(s.name) }}</span>
            @if (s.applicability) {
              <span class="tag" [class.tag-candidate]="s.applicability !== 'CONTEMPORARY'">{{ applicability(s.applicability) }}</span>
            }
            @for (f of s.findings; track $index) {
              <span class="code">{{ show(f) }}</span>
            }
          </div>
          @if (s.run) {
            <details>
              <summary>Evidence of step {{ $index + 1 }}</summary>
              <p class="digest">Run {{ s.run }}, observation {{ s.observation }}</p>
            </details>
          }
        </li>
      }
    </ol>
  `,
})
export class AccessPath {
  readonly steps = input.required<readonly PathStep[]>();
  /** The path leads to a step that nobody saw, and names it. */
  readonly potential = input(false);
  protected readonly show = visible;
  protected readonly step = stepText;

  protected stepKind(kind: string): string {
    return STEP_KIND_TEXT[kind as keyof typeof STEP_KIND_TEXT] ?? kind;
  }

  protected applicability(value: string): string {
    return value === 'CONTEMPORARY' ? 'Current evidence' : value === 'UNCERTAIN' ? 'Uncertain evidence' : value;
  }
}

/** What was read where the access would have been. */
@Component({
  selector: 'idv-access-coverage',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="table-scroll" tabindex="0" role="region" [attr.aria-label]="name()">
      <table data-testid="coverage">
        <thead>
          <tr>
            <th scope="col">Source</th>
            <th scope="col">Partition</th>
            <th scope="col">Kind</th>
            <th scope="col">Type</th>
            <th scope="col">Latest result</th>
            <th scope="col">Freshness</th>
          </tr>
        </thead>
        <tbody>
          @for (c of entries(); track $index) {
            <tr>
              <td>{{ show(c.source) }}</td>
              <td>{{ show(c.partition) }}</td>
              <td>{{ c.kind }}</td>
              <td>{{ show(c.type) }}</td>
              <td>{{ c.latestResult }}</td>
              <td>{{ c.freshness }}</td>
            </tr>
          }
        </tbody>
      </table>
    </div>
  `,
})
export class AccessCoverage {
  readonly entries = input.required<readonly CoverageEntry[]>();
  /** What was denied, where one page has several of these tables. */
  readonly of = input<string>();
  protected readonly name = computed(() => `Coverage of the denial${this.of() === undefined ? '' : `: ${this.of()}`}, scrollable`);
  protected readonly show = visible;
}

export interface Fact {
  label: string;
  /** The groups of a hypothesis are separate items: a name can hold a comma. */
  value: string | string[];
  given: boolean;
}

function valueText(field: string, value: QuestionValue): string | string[] {
  if (value === null) {
    return field === 'declaredGroups' || field === 'login' ? 'Nothing supposed' : 'Not given';
  }
  if (Array.isArray(value)) {
    return value.length === 0 ? 'In no other group' : value.map(visible);
  }
  return value === '' ? (field === 'apiGroup' ? 'Core group (the empty name)' : 'The empty name') : visible(value);
}

/** The parts of a question as the core repeats it. @param of whose name or native identifier the part holds */
export function facts(part: Record<string, QuestionValue> | undefined, of: string): Fact[] {
  return Object.entries(part ?? {}).map(([field, value]) => ({
    label: field === 'name' ? `${of} name` : field === 'nativeId' ? `${of} identifier` : field === 'type' ? `${of} type` : (FIELD_TEXT[field] ?? field),
    value: valueText(field, value),
    given: value !== null,
  }));
}

/**
 * One answer of the access API, shown as it is: the question it answers, the verdict, why, on what it rests and what it
 * does not cover. Nothing is computed from the parts. A part the format requires and that is missing is reported as
 * missing and never left out in silence.
 */
@Component({
  selector: 'idv-access-answer',
  imports: [AccessCoverage, AccessPath, AccessRef, CodedDetails],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let a = answer();
    @let v = text();
    <section class="panel" aria-labelledby="answer-heading" data-testid="answer">
      <h3 id="answer-heading">Answer</h3>
      <div class="verdict" [class]="'verdict verdict-' + v.tone" data-testid="verdict" [attr.data-tone]="v.tone">
        <span class="verdict-symbol" aria-hidden="true">{{ v.symbol }}</span>
        <div>
          <p class="verdict-title" data-testid="verdict-title">{{ v.title }}</p>
          <p>{{ v.explanation }}</p>
          <p data-testid="evaluated-at">Evaluated at {{ show(a.provenance.evaluatedAt) }}.</p>
          @if (v.tone !== 'unrecognised') {
            <p data-testid="definitive">
              @if (a.definitive) {
                The core marks this as an established fact for this layer at the evaluation time.
              } @else {
                <strong>Not an established fact.</strong>
              }
            </p>
          }
          @if (a.association; as link) {
            <div data-testid="association">
              <p><strong>This is about one account of the person:</strong>&ngsp;<idv-access-ref [ref]="link.account" /></p>
              <p>
                The core links them by {{ list(link.basis) }} <span class="code">{{ show(link.outcome) }}</span>
                <span class="code">{{ show(link.currency) }}</span>
              </p>
              @if (link.qualifications.length > 0) {
                <p>Reservations about this link:</p>
                <idv-coded-details [items]="coded(link.qualifications)" />
              }
            </div>
          }
          @if (related()) {
            <p data-testid="related-way">
              <strong>The denial is about this exact request.</strong> The core also names another way to the privilege, or to part
              of it: see the reasons below.
            </p>
          }
          @if (stepOpen()) {
            <p data-testid="step-open">
              <strong>The core could not tell whether the subject could take the access itself.</strong> The reasons below name the step.
            </p>
          }
          <p data-testid="reported">
            As reported: <span class="code">{{ show('' + a.outcome) }}</span>&ngsp;
            <span class="code">{{ a.currency === null ? 'no currency' : show('' + a.currency) }}</span>&ngsp;
            <span class="code">{{ a.definitive === true ? 'definitive' : 'not definitive' }}</span>
          </p>
          <p data-testid="layer">{{ layer() }}</p>
        </div>
      </div>
      @if (a.conditionalOn.length > 0) {
        <div class="notice" data-testid="conditional">
          <strong>This answer is about a hypothesis, not about the subject as observed.</strong>
          <ul>
            @for (key of a.conditionalOn; track key) {
              <li><span class="code">{{ show(key) }}</span>&ngsp;<bdi class="ref-id">{{ show(a.provenance.assumptions[key] ?? 'value not reported') }}</bdi></li>
            }
          </ul>
        </div>
      }

      <h4>Question answered</h4>
      <dl class="facts" data-testid="asked">
        <dt>Domain and source</dt>
        <dd>{{ show(a.question.domain) }} / {{ show(a.question.source) }}</dd>
        @for (f of asked(); track $index) {
          <dt>{{ f.label }}</dt>
          <dd [class.muted]="!f.given">
            @if (isList(f.value)) {
              <ul>
                @for (v of f.value; track $index) {
                  <li><bdi>{{ v }}</bdi></li>
                }
              </ul>
            } @else {
              <bdi>{{ f.value }}</bdi>
            }
          </dd>
        }
      </dl>

      @if (a.outcome === 'POTENTIAL') {
        <h4>The access without the step</h4>
        @if (a.directAccess; as direct) {
          <div data-testid="direct">
            @if (direct.outcome === 'UNKNOWN') {
              <p class="notice"><strong>Not determinable: the subject may have the access already.</strong> This is why:</p>
            } @else {
              <p>
                <strong>{{ direct.currency === 'CONTEMPORARY' ? 'Denied.' : 'Denied, with uncertain evidence.' }}</strong> This does not say that
                the subject cannot get the access.
                {{ direct.reasons.length > 0 ? 'The denial has these reservations:' : 'The core reported no reservation about the denial.' }}
              </p>
            }
            @if (direct.reasons.length > 0) {
              <idv-coded-details [items]="direct.reasons" />
            }
            @if (direct.conditionalOn.length > 0) {
              <div class="notice" data-testid="direct-conditional">
                <strong>This denial is about a hypothesis, not about the subject as observed.</strong>
                <ul>
                  @for (key of direct.conditionalOn; track key) {
                    <li><span class="code">{{ show(key) }}</span>&ngsp;<bdi class="ref-id">{{ show(a.provenance.assumptions[key] ?? 'value not reported') }}</bdi></li>
                  }
                </ul>
              </div>
            }
            <p>
              As reported: <span class="code">{{ direct.outcome }}</span>&ngsp;<span class="code">{{ direct.currency ?? 'no currency' }}</span>&ngsp;
              <span class="code">{{ direct.definitive ? 'definitive' : 'not definitive' }}</span>
            </p>
          </div>
        } @else {
          <p class="notice" data-testid="missing-direct">
            The answer does not say what is known of the access without the step. The subject may have it already.
          </p>
        }
      }

      <h4>{{ reasonsHeading() }}</h4>
      @if (a.reasons.length > 0) {
        <idv-coded-details [items]="a.reasons" data-testid="reasons" />
      } @else {
        <p data-testid="reasons">None reported.</p>
      }

      @if (a.outcome === 'CONFIRMED' || a.outcome === 'POTENTIAL' || a.path) {
        <h4>{{ a.outcome === 'POTENTIAL' ? 'The step, what allows it and what it leads to' : 'How the access is derived' }}</h4>
        @if (a.outcome === 'POTENTIAL' && a.path?.length && !oneStep()) {
          <p class="notice" data-testid="missing-step">The answer does not name one single step of the subject, as it should.</p>
        }
        @if (a.path?.length) {
          <idv-access-path [steps]="a.path!" [potential]="a.outcome === 'POTENTIAL'" />
        } @else {
          <p class="notice" data-testid="missing-path">The answer does not carry the steps it should.</p>
        }
      }

      @if (a.outcome === 'POTENTIAL' || a.outcome === 'UNKNOWN' || a.residualConditions) {
        <h4>{{ a.outcome === 'POTENTIAL' ? 'What must still hold' : 'What would decide' }}</h4>
        @if (a.residualConditions?.length) {
          <idv-coded-details [items]="a.residualConditions!" data-testid="conditions" />
        } @else if (a.outcome === 'POTENTIAL') {
          <p class="notice" data-testid="missing-conditions">The answer does not carry the preconditions it should.</p>
        } @else {
          <p data-testid="conditions">The evaluator names no condition that would decide.</p>
        }
      }

      @if (a.outcome === 'DENIED' || a.coverage) {
        <h4>What the denial rests on</h4>
        @if (a.coverage?.length) {
          <idv-access-coverage [entries]="a.coverage!" />
        } @else {
          <p class="notice" data-testid="missing-coverage">The answer does not carry the coverage it should.</p>
        }
      }
      @if (pathsShown()) {
        <h4>Paths the evaluator does not model</h4>
        <p class="hint" data-testid="unmodelled-hint">{{ a.outcome === 'DENIED' ? 'The denial' : 'This answer' }} says nothing about them.</p>
        <ul data-testid="unmodelled">
          @for (p of unmodelledPaths(); track p) {
            <li>{{ show(unmodelled(p)) }}</li>
          } @empty {
            <li>Not reported by the core.</li>
          }
        </ul>
      }

      <h4>What this answer does not cover</h4>
      <ul data-testid="limits">
        @for (l of a.limits; track $index) {
          <li>{{ show(l) }}</li>
        } @empty {
          <li>The core reported no limits, although every answer has some.</li>
        }
      </ul>

      <h4>Provenance</h4>
      <dl class="facts" data-testid="provenance">
        <dt>Evaluated at</dt>
        <dd>{{ a.provenance.evaluatedAt }}</dd>
        <dt>Evaluator</dt>
        <dd>{{ show(a.provenance.evaluator) }}, version {{ show(a.provenance.evaluatorVersion) }}</dd>
        @for (e of entries(a.provenance.domain); track e[0]) {
          <dt>Taken as given: {{ show(e[0]) }}</dt>
          <dd>{{ show(e[1]) }}</dd>
        }
        @for (e of entries(a.provenance.assumptions); track e[0]) {
          <dt>Supposed in the question: {{ show(e[0]) }}</dt>
          <dd><bdi>{{ show(e[1]) }}</bdi></dd>
        }
        @for (e of entries(a.provenance.epochs); track e[0]) {
          <dt>Epoch of {{ show(e[0]) }}</dt>
          <dd class="digest">{{ show(e[1]) }}</dd>
        }
        <dt>Projection configuration</dt>
        <dd class="digest">{{ a.provenance.configurationDigest }}</dd>
        <dt>Digest of the question</dt>
        <dd class="digest">{{ a.digests.question }}</dd>
        <dt>Digest of the conclusion</dt>
        <dd class="digest">{{ a.digests.semantic }}</dd>
        <dt>Digest of conclusion and evidence</dt>
        <dd class="digest">{{ a.digests.content }}</dd>
        <dt>Digest of the context</dt>
        <dd class="digest">{{ a.digests.context }}</dd>
        @if (a.directAccess; as direct) {
          <dt>Evaluator of the access without the step</dt>
          <dd>{{ show(direct.evaluator) }}, version {{ show(direct.evaluatorVersion) }}</dd>
          <dt>Digest of the access without the step</dt>
          <dd class="digest">{{ show(direct.contentDigest) }}</dd>
        }
        @if (a.association; as link) {
          <dt>Digest of the link to the person</dt>
          <dd class="digest">{{ show('' + link.contextDigest) }}</dd>
        }
      </dl>
    </section>
  `,
})
export class AccessAnswer {
  readonly answer = input.required<AccessEvaluation>();
  /** From the capabilities of the answer's domain: the API states them there. */
  readonly unmodelledPaths = input<readonly string[]>([]);
  /** The reason about indirect ways points at the list of them: wherever it stands, the list is there too. */
  protected readonly pathsShown = computed(() => {
    const { outcome, coverage, reasons, directAccess } = this.answer();
    return outcome === 'DENIED' || coverage !== undefined || [...reasons, ...(directAccess?.reasons ?? [])].some((r) => r.code === 'indirect-paths-not-modelled');
  });

  protected readonly show = visible;
  protected readonly unmodelled = unmodelledText;
  protected readonly isList = (value: string | string[]): value is string[] => Array.isArray(value);
  protected readonly text = computed(() => verdict(this.answer()));
  protected readonly layer = computed(() => LAYER_TEXT[this.answer().layer] ?? `Layer ${this.answer().layer}`);
  /** The format gives a POTENTIAL exactly one step of the subject. */
  protected readonly oneStep = computed(() => this.answer().path?.filter((s) => s.kind === 'IDENTITY_SWITCH').length === 1);
  protected readonly stepOpen = computed(() => leavesStepOpen(this.answer()));
  protected readonly related = computed(() => namesRelatedWay(this.answer()));
  protected readonly reasonsHeading = computed(() => {
    switch (this.answer().outcome) {
      case 'UNKNOWN':
        return 'Why it cannot be determined';
      case 'DENIED':
        return 'Reservations, and what the denial leaves open';
      default:
        return 'Reservations about the evidence';
    }
  });
  protected readonly asked = computed(() => {
    const q = this.answer().question;
    return [...facts(q.subject, 'Subject'), ...facts(q.request, 'Object'), ...facts(q.hypotheses, 'Hypothesis')];
  });

  protected list(names: readonly string[]): string {
    return names.length === 0 ? 'a rule it does not name' : names.map(visible).join(', ');
  }

  protected coded(codes: readonly string[]): CodedDetail[] {
    return codes.map((code) => ({ code, detail: '' }));
  }

  protected entries(map: Record<string, string>): [string, string][] {
    return Object.entries(map);
  }
}
