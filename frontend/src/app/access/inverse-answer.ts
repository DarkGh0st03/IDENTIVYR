import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { AccessRef, CodedDetails, facts } from './access-answer';
import { CodedDetail, EntityRef, InverseAccessEvaluation, InverseLine } from './access.models';
import { LAYER_TEXT, codeMeaning, unmodelledText, visible } from './access-text';
import { PartHead, PartMore, RowParts } from './row-parts';

/** The subjects of one outcome. Each says how sure it is by itself: a list has no common certainty. */
@Component({
  selector: 'idv-inverse-lines',
  imports: [AccessRef, CodedDetails, PartHead, PartMore],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <idv-part-head [parts]="parts" [name]="name()" />
    <ul class="path" #rows>
      @for (l of parts.shown(); track l) {
        <li data-testid="line">
          <idv-access-ref [ref]="l.subject" />
          @if (l.subject.type === 'pg.public') {
            <p class="hint" data-testid="everybody">PUBLIC is no role: what it has, every role of the server has.</p>
          }
          @if (l.currency !== null) {
            <span class="tag" [class.tag-candidate]="!l.definitive">{{ certainty(l) }}</span>
          }
          @if (l.askedAs; as other) {
            <p class="hint" data-testid="asked-as">
              This is a group. The evaluator was asked about an invented member of this group alone: <idv-access-ref [ref]="other" />
            </p>
          }
          @if (l.conditionalOn.length > 0) {
            <p data-testid="conditional"><strong>Only under a hypothesis:</strong> {{ names(l.conditionalOn) }}</p>
          }
          @if (l.residualConditions.length > 0) {
            <p>{{ l.currency === null ? 'What would decide:' : 'What must still hold:' }}</p>
            <idv-coded-details [items]="l.residualConditions" />
          }
          @if (reasons(l); as why) {
            @if (why.length > 0) {
              <details>
                <summary>{{ l.currency === null ? 'Why it cannot be determined' : 'Reservations' }} ({{ why.length }})</summary>
                <idv-coded-details [items]="why" />
              </details>
            }
          }
        </li>
      }
    </ul>
    <idv-part-more [parts]="parts" [list]="rows" />
  `,
})
export class InverseLines {
  readonly lines = input.required<readonly InverseLine[]>();
  readonly name = input.required<string>();
  protected readonly parts = new RowParts(this.lines, (line) => line.subject.nativeId);

  protected certainty(line: InverseLine): string {
    return line.definitive ? 'Established fact' : line.currency === 'CONTEMPORARY' ? 'Current evidence, not an established fact' : 'Uncertain evidence, not an established fact';
  }

  protected reasons(line: InverseLine): CodedDetail[] {
    return [...line.notes, ...line.reasons];
  }

  protected names(names: readonly string[]): string {
    return names.map(visible).join(', ');
  }
}

/** The subjects that the core did not come to. */
@Component({
  selector: 'idv-inverse-refs',
  imports: [AccessRef, PartHead, PartMore],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <idv-part-head [parts]="parts" [name]="name()" />
    <ul class="path" #rows>
      @for (s of parts.shown(); track s) {
        <li><idv-access-ref [ref]="s" /></li>
      }
    </ul>
    <idv-part-more [parts]="parts" [list]="rows" />
  `,
})
export class InverseRefs {
  readonly refs = input.required<readonly EntityRef[]>();
  readonly name = input.required<string>();
  protected readonly parts = new RowParts(this.refs, (ref) => ref.nativeId);
}

/**
 * Who has an access, as the core answers it (ADR-056 §8). What the lists cannot contain comes before the lists, and the
 * subjects nobody can tell about stand beside those who have the access: without either, a list would look like
 * everybody. Nothing is computed from the parts.
 */
@Component({
  selector: 'idv-inverse-answer',
  imports: [CodedDetails, InverseLines, InverseRefs],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let a = answer();
    @let n = a.counts;
    <section class="panel" aria-labelledby="answer-heading" data-testid="inverse-answer">
      <h3 id="answer-heading">Answer</h3>
      @if (a.subjectSet.enumerable) {
        <p data-testid="complete">
          <strong>Nobody is missing from this answer,</strong> according to the core: every subject of this source that could have the access was
          evaluated. That holds within the limits below.
        </p>
      } @else {
        <div class="notice" data-testid="incomplete">
          <p><strong>Somebody who is not listed may have the access too.</strong> The core cannot name every subject, because:</p>
          <idv-coded-details [items]="a.subjectSet.reasons" />
        </div>
      }
      <p data-testid="counts">
        Of {{ n.candidates }} known {{ n.candidates === 1 ? 'subject' : 'subjects' }}: {{ n.CONFIRMED }} confirmed, {{ n.UNKNOWN }} not
        determinable, {{ n.POTENTIAL }} potential, {{ n.DENIED }} denied, {{ n.NOT_EVALUATED }} not evaluated. Evaluated at
        {{ show(a.provenance.evaluatedAt) }}.
      </p>

      @if (steps().length > 0) {
        <p class="notice" data-testid="no-steps">
          <strong>This answer does not look for steps.</strong> A subject counted as denied, or listed as not determinable, could still take the
          access itself. To know, ask about that subject alone.
        </p>
      }

      <h4>Question answered</h4>
      <dl class="facts" data-testid="asked">
        <dt>Domain and source</dt>
        <dd>{{ show(a.question.domain) }}, <bdi>{{ show(a.question.source) }}</bdi></dd>
        @for (f of asked(); track f.label) {
          <dt>{{ f.label }}</dt>
          <dd [class.muted]="!f.given"><bdi>{{ f.value }}</bdi></dd>
        }
        <dt>Layer</dt>
        <dd>{{ show(layer()) }}</dd>
      </dl>

      <h4>{{ holders() }} ({{ n.CONFIRMED }})</h4>
      <div data-testid="confirmed">
        @if (n.CONFIRMED > 0) {
          <idv-inverse-lines [lines]="a.confirmed" [name]="holders()" />
        } @else {
          <p>None of the evaluated subjects is confirmed.</p>
        }
      </div>

      <h4>Not determinable ({{ n.UNKNOWN }})</h4>
      <div data-testid="unknown">
        @if (n.UNKNOWN > 0) {
          <p class="notice"><strong>These are not without the access.</strong> The evaluator cannot tell: each of them may have it or not.</p>
          <idv-inverse-lines [lines]="a.unknown" name="Not determinable" />
        } @else {
          <p>None of the evaluated subjects.</p>
        }
      </div>

      @if (n.NOT_EVALUATED > 0) {
        <h4>Not evaluated ({{ n.NOT_EVALUATED }})</h4>
        <div data-testid="not-evaluated">
          <p class="notice"><strong>Nothing is known about these.</strong> The core stopped before them: each of them may have the access or not.</p>
          <idv-inverse-refs [refs]="a.notEvaluated" name="Not evaluated" />
        </div>
      }

      @if (n.POTENTIAL > 0) {
        <h4>Potential: not a confirmed access ({{ n.POTENTIAL }})</h4>
        <div data-testid="potential">
          <p>These could give themselves the access, if every open precondition holds. This answer does not say whether they have it already.</p>
          <idv-inverse-lines [lines]="a.potential" name="Potential" />
        </div>
      }

      <h4>Denied ({{ n.DENIED }})</h4>
      <div data-testid="denied">
        <p>The core counts them and does not name them. To see why one subject is denied, ask about that subject alone.</p>
        @if (denied().length > 0) {
          <p>What these denials leave open:</p>
          <ul>
            @for (d of denied(); track d[0]) {
              <li>
                {{ d[1] }} of {{ n.DENIED }}: {{ meaning(d[0]) ?? 'The console has no explanation of this code.' }} <span class="code">{{ show(d[0]) }}</span>
              </li>
            }
          </ul>
        }
      </div>

      <h4>Ways this answer does not cover</h4>
      <ul data-testid="unmodelled">
        @for (p of unmodelledPaths(); track p) {
          <li>{{ show(unmodelled(p)) }}</li>
        } @empty {
          <li>Not reported by the core.</li>
        }
      </ul>

      <h4>Limits stated by the core</h4>
      <ul data-testid="limits">
        @for (l of a.limits; track $index) {
          <li>{{ show(l) }}</li>
        } @empty {
          <li>The core reported no limits, although every answer has some.</li>
        }
      </ul>

      <h4>Provenance</h4>
      <dl class="facts" data-testid="provenance">
        <dt>Evaluator</dt>
        <dd>{{ show('' + a.provenance.evaluator) }}, version {{ show('' + a.provenance.evaluatorVersion) }}</dd>
        @for (e of entries(a.provenance.domain); track e[0]) {
          <dt>Taken as given: {{ show(e[0]) }}</dt>
          <dd>{{ show(e[1]) }}</dd>
        }
        @for (e of entries(a.provenance.epochs); track e[0]) {
          <dt>Epoch of {{ show(e[0]) }}</dt>
          <dd class="digest">{{ show(e[1]) }}</dd>
        }
        <dt>Projection configuration</dt>
        <dd class="digest">{{ show('' + a.provenance.configurationDigest) }}</dd>
        <dt>Digest of the question</dt>
        <dd class="digest">{{ show('' + a.digests.question) }}</dd>
      </dl>
    </section>
  `,
})
export class InverseAnswer {
  readonly answer = input.required<InverseAccessEvaluation>();
  readonly unmodelledPaths = input<readonly string[]>([]);
  /** The steps the core looks for in the question about one subject only. */
  readonly steps = input<readonly string[]>([]);

  protected readonly show = visible;
  protected readonly meaning = codeMeaning;
  protected readonly unmodelled = unmodelledText;
  /** A membership is not yet an access to anything (ADR-050). */
  protected readonly membership = computed(() => this.answer().question.domain === 'active-directory-membership');
  protected readonly holders = computed(() => (this.membership() ? 'Members' : 'Have the access'));
  protected readonly layer = computed(() => LAYER_TEXT[this.answer().layer] ?? `Layer ${this.answer().layer}`);
  protected readonly asked = computed(() => facts(this.answer().question.request, 'Object'));
  protected readonly denied = computed(() => Object.entries(this.answer().deniedReasons));

  protected entries(map: Record<string, string>): [string, string][] {
    return Object.entries(map);
  }
}
