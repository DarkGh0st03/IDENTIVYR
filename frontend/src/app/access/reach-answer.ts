import { ChangeDetectionStrategy, Component, computed, input, output, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { AccessRef, CodedDetails } from './access-answer';
import { ReachEvaluation, ReachLine, RulePart } from './access.models';
import { LAYER_TEXT, visible } from './access-text';
import { KubernetesPermission, KubernetesPermissionQuestion, permissions } from './reach-permissions';
import { groupText, nameText, placeText, reachMeaning, resourceText } from './reach-text';

/** Written values, each in a box of its own: a value can hold a comma or a space. */
@Component({
  selector: 'idv-written',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `@for (v of values(); track $index) {<bdi class="code">{{ v }}</bdi>&ngsp;}`,
})
export class Written {
  readonly values = input.required<readonly string[]>();
}

/** The parts of a rule that share a heading, each with its reason and with what exactly it is about. */
@Component({
  selector: 'idv-rule-parts',
  imports: [Written],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <ul>
      @for (p of parts(); track $index) {
        <li data-testid="part">
          {{ meaning(p.reason) ?? 'The console has no explanation of this code.' }} <span class="code">{{ show(p.reason) }}</span>
          <div>
            Verbs: <idv-written [values]="p.verbs.map(show)" />
            @if (p.resources.length > 0) {
              Resources: <idv-written [values]="p.resources.map(resource)" />
              Names: @if (p.names.length > 0) {<idv-written [values]="p.names.map(name)" />} @else {whatever the name}
            }
            @if (p.urls.length > 0) {
              URLs: <idv-written [values]="p.urls.map(show)" />
            }
          </div>
        </li>
      }
    </ul>
  `,
})
export class RuleParts {
  readonly parts = input.required<readonly RulePart[]>();
  protected readonly show = visible;
  protected readonly name = nameText;
  protected readonly resource = resourceText;
  protected readonly meaning = reachMeaning;
}

/** One rule through one binding, as it is written, with everything that limits it in sight. */
@Component({
  selector: 'idv-reach-line',
  imports: [AccessRef, CodedDetails, RuleParts, Written],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let l = line();
    <p>
      <strong data-testid="place"><bdi>{{ place(l.namespace) }}</bdi></strong>, by the role <bdi>{{ show(l.roleName) }}</bdi>&ngsp;
      <span class="tag" [class.tag-candidate]="l.currency !== 'CONTEMPORARY'" data-testid="certainty">{{ certainty() }}</span>
    </p>
    <dl class="facts" data-testid="rule">
      <dt>Verbs</dt>
      <dd><idv-written [values]="l.verbs.map(show)" /></dd>
      @if (l.resources.length > 0 || l.apiGroups.length > 0 || l.urls.length === 0) {
        <dt>API groups</dt>
        <dd><idv-written [values]="l.apiGroups.map(group)" />@if (l.apiGroups.length === 0) {None written}</dd>
        <dt>Resources</dt>
        <dd><idv-written [values]="l.resources.map(show)" />@if (l.resources.length === 0) {None written}</dd>
        <dt>Names</dt>
        <dd><idv-written [values]="l.names.map(name)" />@if (l.names.length === 0) {Whatever the name}</dd>
      }
      @if (l.urls.length > 0) {
        <dt>URL paths</dt>
        <dd><idv-written [values]="l.urls.map(show)" /></dd>
      }
    </dl>
    @if (l.notGranted.length > 0) {
      <div class="notice" data-testid="not-granted">
        <strong>Not given by this rule here:</strong>
        <idv-rule-parts [parts]="l.notGranted" />
      </div>
    }
    @if (l.undecided.length > 0) {
      <div class="notice" data-testid="undecided">
        <strong>Nobody can tell whether this is given:</strong>
        <idv-rule-parts [parts]="l.undecided" />
      </div>
    }
    @if (l.uncertain.length > 0) {
      <div class="notice" data-testid="uncertain">
        <strong>{{ l.outcome === 'CONFIRMED' ? 'Given, but resting on something nobody observed:' : 'Would also rest on something nobody observed:' }}</strong>
        <idv-rule-parts [parts]="l.uncertain" />
      </div>
    }
    @if (l.outcome === 'UNKNOWN') {
      <div data-testid="open">
        Why it cannot be determined:
        <idv-coded-details [items]="l.reasons" [words]="meaning" />
      </div>
    }
    <details>
      <summary>{{ l.outcome === 'CONFIRMED' ? 'Reservations (' + l.reasons.length + ') and where this comes from' : 'Where this comes from' }}<span class="visually-hidden">{{ which() }}</span></summary>
      @if (l.outcome === 'CONFIRMED') {
        <div data-testid="reservations">
          @if (l.reasons.length > 0) {
            <idv-coded-details [items]="l.reasons" [words]="meaning" />
          } @else if (l.currency === 'UNCERTAIN') {
            <p>The core gave no reason for the uncertain evidence.</p>
          }
        </div>
      }
      <p>The binding names the account by:</p>
      <ul data-testid="ways">
        @for (w of l.ways; track $index) {
          <li>
            {{ way(w.kind) }} <bdi>{{ show(w.name) }}</bdi>&ngsp;@if (!w.usable) {<strong>(not established)</strong>&ngsp;}
            <idv-access-ref [ref]="w.subject" />
          </li>
        }
      </ul>
      <ul data-testid="references">
        <li>Binding: <idv-access-ref [ref]="l.binding" /></li>
        <li>Role: <idv-access-ref [ref]="l.role" /></li>
        <li>Rule: <idv-access-ref [ref]="l.rule" /></li>
      </ul>
    </details>
    @if (askable(); as ask) {
      <details data-testid="permissions" (toggle)="opened.set($any($event.target).open)">
        <summary>Prepare a question about one permission<span class="visually-hidden">{{ which() }}</span></summary>
        @if (opened()) {
          <p class="hint">
            It asks whether the account has this access, by whatever rule, on the last reading at that moment: the answer can differ from this line.
            Nothing is sent before you press Ask.
            @if (ask.left > 0) {
              <span data-testid="left-out">Not offered: {{ ask.left }} that this rule does not give here, that nobody can tell, or that need a place it does not name.</span>
            }
          </p>
          <ul>
            @for (p of ask.ask; track $index) {
              <li><button type="button" data-testid="prepare" (click)="prepare.emit(p)"><bdi>{{ describe(p) }}</bdi></button></li>
            }
          </ul>
        }
      </details>
    } @else {
      <p class="hint" data-testid="not-precise">No question is prepared from this line: {{ why() }}.</p>
    }
  `,
})
export class ReachLineView {
  readonly line = input.required<ReachLine>();
  readonly prepare = output<KubernetesPermission>();
  protected readonly opened = signal(false);
  protected readonly show = visible;
  protected readonly group = groupText;
  protected readonly name = nameText;
  protected readonly place = placeText;
  protected readonly meaning = reachMeaning;
  private readonly found = computed(() => permissions(this.line()));
  protected readonly askable = computed(() => {
    const found = this.found();
    return 'ask' in found ? found : null;
  });
  protected readonly why = computed(() => {
    const found = this.found();
    return 'why' in found ? found.why : '';
  });
  /** Tells the controls of the lines apart for who hears them without the line. */
  protected readonly which = computed(() => `, rule ${visible(this.line().rule.nativeId)} by the binding ${visible(this.line().binding.nativeId)}`);
  protected readonly certainty = computed(() => {
    const { outcome, currency } = this.line();
    return outcome === 'UNKNOWN' ? 'Not determinable' : currency === 'CONTEMPORARY' ? 'Gives access, on current evidence' : 'Gives access, on uncertain evidence';
  });

  protected way(kind: string): string {
    return kind === 'ServiceAccount' ? 'the service account' : kind === 'Group' ? 'its group' : kind === 'User' ? 'its user name' : visible(kind);
  }

  protected describe(p: KubernetesPermission): string {
    const what = p.url ?? `${p.resource}${p.subresource === null ? '' : `/${p.subresource}`}`;
    return visible(`${p.verb} ${what}${p.name === null ? '' : ` named ${p.name}`}`) + (p.namespace === null ? '' : ` in namespace ${visible(p.namespace)}`);
  }
}

/**
 * What an account reaches, as the core answers it (ADR-056 §12). What the list can lack comes before the list, the rules nobody can tell
 * about are apart from those that give access, and what limits a rule stands under it. Nothing is computed from the parts.
 */
@Component({
  selector: 'idv-reach-answer',
  imports: [AccessRef, CodedDetails, ReachLineView, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let a = answer();
    @let n = a.counts;
    <section class="panel reach" aria-labelledby="answer-heading" data-testid="reach-answer">
      <h3 id="answer-heading">Answer</h3>
      @if (a.complete) {
        <div data-testid="complete">
          <p>
            <strong>According to the core, no direct grant is missing from this list, for the bindings {{ boundary() }}.</strong> That holds within the
            limits below.
            @if (n.UNKNOWN > 0) {
              The rules that cannot be determined stay open.
            }
          </p>
          @if (a.question.within !== null) {
            <p>What the account reaches in other namespaces was not asked.</p>
          }
        </div>
      } @else {
        <div class="notice" data-testid="incomplete">
          <p><strong>This list can lack rules: the account may reach more than it shows.</strong> It is about the bindings {{ boundary() }}, and it is not complete, because:</p>
          <idv-coded-details [items]="a.why" [words]="meaning" />
        </div>
      }
      @if (!a.subjectObserved) {
        <p class="notice" data-testid="not-observed">
          <strong>This service account was not observed.</strong> Its name may be wrong, or it may not exist. The list is about the name, and says nothing about a
          real account.
        </p>
      }
      <p data-testid="counts">
        {{ n.CONFIRMED }} {{ n.CONFIRMED === 1 ? 'rule gives' : 'rules give' }} access, {{ n.UNKNOWN }} cannot be determined, {{ n.WITHOUT_EFFECT }} without
        effect. Bindings not examined: {{ n.NOT_EVALUATED }}.
      </p>
      <p data-testid="evaluated-at">
        Evaluated at {{ show(a.provenance.evaluatedAt) }}, on the last reading of the source. The answer does not say when that was: see
        <a [routerLink]="['/sources']">Sources</a>.
      </p>
      <p class="hint" data-testid="reach-means">
        Only for Kubernetes service accounts, and only direct access. These are rules, not objects: a rule for Secrets does not say that there is one.
      </p>

      <h4>Question answered</h4>
      <dl class="facts" data-testid="asked">
        <dt>Domain and source</dt>
        <dd>{{ show(a.question.domain) }}, <bdi>{{ show(a.question.source) }}</bdi></dd>
        <dt>Account</dt>
        <dd><bdi>{{ show(a.question.subject.name) }}</bdi></dd>
        <dt>Where</dt>
        <dd>The bindings {{ boundary() }}</dd>
        <dt>Layer</dt>
        <dd>{{ show(layer()) }}</dd>
      </dl>

      <h4>Rules that give access ({{ n.CONFIRMED }})</h4>
      <div data-testid="confirmed">
        @if (n.CONFIRMED > 0) {
          <ul class="path">
            @for (l of confirmed(); track $index) {
              <li data-testid="line"><idv-reach-line [line]="l" (prepare)="ask($event)" /></li>
            }
          </ul>
        } @else if (stillOpen().length > 0) {
          <p><strong>No rule is confirmed. This does not mean that the account reaches nothing:</strong></p>
          <ul data-testid="still-open">
            @for (o of stillOpen(); track o) {
              <li>{{ o }}</li>
            }
          </ul>
        } @else {
          <p>No rule was found that gives this account a direct access through the bindings {{ boundary() }}.</p>
        }
      </div>

      <h4>Not determinable ({{ n.UNKNOWN }})</h4>
      <div data-testid="unknown">
        @if (n.UNKNOWN > 0) {
          <p class="notice"><strong>These are neither an access nor a missing one.</strong> The evaluator cannot tell whether each of them gives something.</p>
          <ul class="path">
            @for (l of unknown(); track $index) {
              <li data-testid="line"><idv-reach-line [line]="l" (prepare)="ask($event)" /></li>
            }
          </ul>
        } @else {
          <p>None of the evaluated rules.</p>
        }
      </div>

      @if (n.NOT_EVALUATED > 0) {
        <h4>Bindings not examined ({{ n.NOT_EVALUATED }})</h4>
        <div data-testid="not-evaluated">
          <p class="notice"><strong>Nothing is known about these.</strong> The core stopped before them: each may give the account something or not, or name others only.</p>
          <ul>
            @for (c of a.notEvaluated.count; track $index) {
              <li><bdi>{{ place(c.namespace) }}</bdi>: {{ c.bindings }}</li>
            }
          </ul>
          @if (a.notEvaluated.onlyCounted) {
            <p data-testid="only-counted">They are more than an answer names, so the core only counts them.</p>
          } @else {
            <details>
              <summary>Which bindings ({{ a.notEvaluated.bindings.length }})</summary>
              <ul class="path">
                @for (b of a.notEvaluated.bindings; track $index) {
                  <li><idv-access-ref [ref]="b" /></li>
                }
              </ul>
            </details>
          }
        </div>
      }

      <h4>Rules without effect ({{ n.WITHOUT_EFFECT }})</h4>
      <div data-testid="without-effect">
        <p>Rules that give nothing where they are bound. The core counts them and does not name them.</p>
        @if (without().length > 0) {
          <p>Why, where a rule can have several reasons:</p>
          <ul>
            @for (w of without(); track w[0]) {
              <li>{{ w[1] }}: {{ meaning(w[0]) ?? 'The console has no explanation of this code.' }} <span class="code">{{ show(w[0]) }}</span></li>
            }
          </ul>
        }
      </div>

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
        <dd class="digest">{{ show(a.digests.question) }}</dd>
      </dl>
    </section>
  `,
})
export class ReachAnswer {
  readonly answer = input.required<ReachEvaluation>();
  /** One permission of a line, to be asked about. Nothing is sent. */
  readonly prepare = output<KubernetesPermissionQuestion>();

  protected readonly show = visible;
  protected readonly place = placeText;
  protected readonly meaning = reachMeaning;
  protected readonly layer = computed(() => LAYER_TEXT[this.answer().layer] ?? `Layer ${this.answer().layer}`);
  protected readonly confirmed = computed(() => this.answer().lines.filter((l) => l.outcome === 'CONFIRMED'));
  protected readonly unknown = computed(() => this.answer().lines.filter((l) => l.outcome === 'UNKNOWN'));
  protected readonly without = computed(() => Object.entries(this.answer().withoutEffectReasons));
  /** Where the bindings are that the answer is about. It goes with every sentence about what is or is not in the list. */
  protected readonly boundary = computed(() => {
    const { within } = this.answer().question;
    return within === null ? 'in the namespaces that are read and those of the whole cluster' : `in namespace ${visible(within)} and those of the whole cluster`;
  });
  /** What keeps "no rule" from meaning "no access". */
  protected readonly stillOpen = computed(() => {
    const { counts, complete, subjectObserved } = this.answer();
    return [
      ...(complete ? [] : ['The list is not complete, for the reasons above.']),
      ...(counts.UNKNOWN > 0 ? [`Rules that cannot be determined, listed below: ${counts.UNKNOWN}.`] : []),
      ...(counts.NOT_EVALUATED > 0 ? [`Bindings that were not examined: ${counts.NOT_EVALUATED}.`] : []),
      ...(subjectObserved ? [] : ['The account was not observed, so nothing follows for a real one.']),
    ];
  });

  protected ask(permission: KubernetesPermission): void {
    const { source, subject } = this.answer().question;
    this.prepare.emit({ source, user: subject.name, permission });
  }

  protected entries(map: Record<string, string>): [string, string][] {
    return Object.entries(map);
  }
}
