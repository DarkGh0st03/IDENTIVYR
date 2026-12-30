import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { RowAccessEvaluation, RowPart, RowPrivilege } from './access.models';
import { AccessCoverage, AccessPath, AccessRef, CodedDetails, facts } from './access-answer';
import { namesOtherWayToRows, unmodelledText, visible } from './access-text';
import { ROW_LAYERS, contradictions, loginText, outcomeText, rowVerdict } from './rows-text';

/** What one part of the answer says: its outcome in words, why, and what it rests on. */
@Component({
  selector: 'idv-row-part',
  imports: [AccessCoverage, AccessPath, CodedDetails],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let p = part();
    <p data-testid="part-outcome">
      @if (text(); as t) {
        <span aria-hidden="true">{{ t.symbol }}</span>&ngsp;<strong>{{ t.title }}</strong>&ngsp;
      } @else {
        <strong>Not recognised</strong>&ngsp;
      }
      <span class="code">{{ p.outcome }}</span>&ngsp;<span class="code">{{ p.currency ?? 'no currency' }}</span>
    </p>
    @if (p.reasons.length > 0) {
      <idv-coded-details [items]="p.reasons" data-testid="part-reasons" />
    }
    @if (p.residualConditions?.length) {
      <p>What would decide:</p>
      <idv-coded-details [items]="p.residualConditions!" data-testid="part-conditions" />
    }
    <details>
      <summary>What it rests on: {{ label() }}</summary>
      @if (p.path; as steps) {
        <idv-access-path [steps]="steps" />
      }
      @if (p.coverage; as entries) {
        <idv-access-coverage [entries]="entries" [of]="label()" />
      }
      <dl class="facts">
        <dt>Evaluator</dt>
        <dd>{{ show(p.provenance.evaluator) }}, version {{ show(p.provenance.evaluatorVersion) }}</dd>
        <dt>Digest of the conclusion</dt>
        <dd class="digest">{{ show(p.digests.semantic) }}</dd>
        <dt>Digest of conclusion and evidence</dt>
        <dd class="digest">{{ show(p.digests.content) }}</dd>
        <dt>Digest of the context</dt>
        <dd class="digest">{{ show(p.digests.context) }}</dd>
      </dl>
    </details>
  `,
})
export class RowPartView {
  readonly part = input.required<RowPart>();
  /** Names the part in the control that opens its evidence: several stand on one page. */
  readonly label = input.required<string>();
  protected readonly show = visible;
  protected readonly text = computed(() => outcomeText(this.part().outcome, this.part().currency));
}

const perhapsAnotherRole = (part: RowPart) => part.reasons.some((r) => r.code === 'role-settings-not-observed');

/**
 * The answer about the rows of one relation (FR-046): the outcome with what was supposed about the login beside it, why it is
 * denied, and the three layers, each with an outcome of its own. The console adds one judgement only: whether the parts
 * agree with each other. If they do not, it gives no outcome.
 */
@Component({
  selector: 'idv-rows-answer',
  imports: [AccessRef, CodedDetails, RowPartView],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let a = answer();
    @let v = text();
    <section class="panel" aria-labelledby="answer-heading" data-testid="rows-answer">
      <h3 id="answer-heading">Answer about the rows</h3>
      <div class="verdict" [class]="'verdict verdict-' + v.tone" data-testid="verdict" [attr.data-tone]="v.tone">
        <span class="verdict-symbol" aria-hidden="true">{{ v.symbol }}</span>
        <div>
          <p class="verdict-title" data-testid="verdict-title">{{ v.title }}</p>
          <p data-testid="explanation">{{ v.explanation }}</p>
          @if (wrong().length > 0) {
            <ul data-testid="contradictions">
              @for (w of wrong(); track w) {
                <li>{{ w }}</li>
              }
            </ul>
          }
          <p data-testid="hypothesis">
            @if (login(); as l) {
              <strong>Supposed, not observed:</strong> {{ l.if }}.
            } @else {
              <strong>Nothing was supposed about the login.</strong> Without that the answer is never Confirmed.
            }
          </p>
          @if (wrong().length === 0) {
            @if (policy()) {
              <p data-testid="policy">
                <strong>A policy exists and was not evaluated.</strong> It decides which rows the role reaches: perhaps all, some or none.
              </p>
            }
            @if (otherWay()) {
              <p data-testid="related-way">
                <strong>The denial is about the role as it logs in.</strong> The core also names another way that may lead to the rows: see the layers
                below.
              </p>
            }
            @if (startsAs()) {
              <p data-testid="starts-as">
                <strong>The role as it is would be denied.</strong> A session of it could begin as another role, by a setting that is not observed.
                That is why the answer is not Denied.
              </p>
            }
            @if (a.outcome === 'CONFIRMED') {
              <p data-testid="settings">
                <strong>Settings of the role and of the database are not observed.</strong> If one changes the role at login or makes transactions
                read-only, the role may be able to do less than this.
              </p>
            }
            <p data-testid="definitive">
              @if (a.definitive) {
                The core marks this as an established fact at the evaluation time.
              } @else {
                <strong>Not an established fact.</strong>
              }
            </p>
          }
          <p data-testid="evaluated-at">Evaluated at {{ show(first().evaluatedAt) }}.</p>
          <p data-testid="reported">
            As reported: <span class="code">{{ a.outcome }}</span>&ngsp;<span class="code">{{ a.currency ?? 'no currency' }}</span>&ngsp;
            <span class="code">{{ a.definitive ? 'definitive' : 'not definitive' }}</span>
          </p>
        </div>
      </div>

      @if (a.causes.length > 0) {
        <h4>Why it is denied</h4>
        <idv-coded-details [items]="a.causes" data-testid="causes" />
      }

      <h4>Question answered</h4>
      <dl class="facts" data-testid="asked">
        <dt>Domain and source</dt>
        <dd>{{ show(a.question.domain) }} / {{ show(a.question.source) }}</dd>
        @for (f of asked(); track $index) {
          <dt>{{ f.label }}</dt>
          <dd [class.muted]="!f.given"><bdi>{{ f.value }}</bdi></dd>
        }
      </dl>

      <h4>The three layers</h4>
      <p class="hint">All three are needed. One that denies is enough to deny, and one that is not determinable leaves the answer open.</p>
      @for (l of layers; track l.name) {
        <section [attr.data-testid]="'layer-' + l.name" [attr.aria-labelledby]="'layer-heading-' + l.name">
          <h5 [id]="'layer-heading-' + l.name">{{ l.title }}</h5>
          <idv-row-part [part]="a.layers[l.name]" [label]="l.title" />
          @if (l.name === 'privileges') {
            <p>The three privileges it is made of:</p>
            <ul data-testid="privileges">
              @for (p of a.privileges; track $index) {
                <li>
                  <p><strong>{{ show(p.privilege) }}</strong> on <idv-access-ref [ref]="p.on" /></p>
                  <idv-row-part [part]="p" [label]="show(p.privilege)" />
                  @if (onColumns(p)) {
                    <p class="notice" data-testid="on-columns">
                      This speaks of the whole relation. The privilege may be given on single columns, so the layer does not take it for a denial.
                    </p>
                  } @else if (p.outcome === 'DENIED' && privilegesStartAs()) {
                    <p class="notice" data-testid="as-it-is">
                      This speaks of the role as it is. A session could begin as another role, so the layer does not take it for a denial.
                    </p>
                  }
                </li>
              }
            </ul>
          }
        </section>
      }

      @if (pathsShown()) {
        <h4>Paths the evaluator does not model</h4>
        <p class="hint">The answer says nothing about them.</p>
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
        @for (e of given(); track e[0]) {
          <dt>Taken as given: {{ show(e[0]) }}</dt>
          <dd>{{ show(e[1]) }}</dd>
        }
        @for (e of epochs(); track e[0]) {
          <dt>Epoch of {{ show(e[0]) }}</dt>
          <dd class="digest">{{ show(e[1]) }}</dd>
        }
        <dt>Projection configuration</dt>
        <dd class="digest">{{ show(first().configurationDigest) }}</dd>
        <dt>Digest of the question</dt>
        <dd class="digest">{{ show(a.digests.question) }}</dd>
      </dl>
    </section>
  `,
})
export class RowsAnswer {
  readonly answer = input.required<RowAccessEvaluation>();
  /** From the capabilities of the domain: the API states them there. */
  readonly unmodelledPaths = input<readonly string[]>([]);

  protected readonly layers = ROW_LAYERS;
  protected readonly show = visible;
  protected readonly unmodelled = unmodelledText;
  protected readonly text = computed(() => rowVerdict(this.answer()));
  protected readonly wrong = computed(() => contradictions(this.answer()));
  protected readonly login = computed(() => loginText(this.answer().question.hypotheses['login']));
  private readonly parts = computed(() => ROW_LAYERS.map((l) => this.answer().layers[l.name]));
  protected readonly policy = computed(() => this.answer().layers.rowSecurity.reasons.some((r) => r.code === 'policy-not-evaluated'));
  protected readonly startsAs = computed(() => this.parts().some(perhapsAnotherRole));
  protected readonly privilegesStartAs = computed(() => perhapsAnotherRole(this.answer().layers.privileges));
  protected readonly otherWay = computed(() => this.answer().outcome === 'DENIED' && this.parts().some(namesOtherWayToRows));
  /** The reason about indirect ways points at the list of them: wherever it stands, the list is there too. */
  protected readonly pathsShown = computed(
    () =>
      this.answer().outcome === 'DENIED' ||
      [...this.parts(), ...this.answer().privileges].some((p) => p.reasons.some((r) => r.code === 'indirect-paths-not-modelled')),
  );
  protected readonly first = computed(() => this.parts()[0].provenance);
  protected readonly given = computed(() => Object.entries(Object.assign({}, ...this.parts().map((p) => p.provenance.domain)) as Record<string, string>));
  protected readonly epochs = computed(() => Object.entries(Object.assign({}, ...this.parts().map((p) => p.provenance.epochs)) as Record<string, string>));
  protected readonly asked = computed(() => {
    const q = this.answer().question;
    return [...facts(q.subject, 'Subject'), ...facts(q.request, 'Object'), ...facts(q.hypotheses, 'Hypothesis')];
  });

  /** A privilege denied on the whole relation, that columns could still have: the core leaves the layer open for it. */
  protected onColumns(p: RowPrivilege): boolean {
    return p.outcome === 'DENIED' && p.reasons.some((r) => r.code === 'granted-on-columns' || r.code === 'columns-not-observed');
  }
}
