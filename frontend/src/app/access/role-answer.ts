import { ChangeDetectionStrategy, Component, computed, input, output, signal } from '@angular/core';
import { AccessRef, CodedDetails } from './access-answer';
import { LAYER_TEXT, visible } from './access-text';
import { ListEnd, ListTime } from './list-parts';
import { byText, idOf, listMeaning, ruleText, typeText } from './lists-text';
import { HeldPrivilege, OtherRole, RoleLine, RoleReachEvaluation } from './lists.models';
import { Prepared, identityQuestion, privilegeQuestion } from './lists-prepare';

/** Privileges of one line that agree in everything else. */
interface HeldAlike {
  names: string[];
  held: HeldPrivilege;
}

/** One object, or one column, with what the role has on it. */
@Component({
  selector: 'idv-role-line',
  imports: [AccessRef, CodedDetails],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let l = line();
    <p>
      <idv-access-ref [ref]="l.object" />@if (l.column !== null) {, <strong data-testid="column">column {{ l.column }} only</strong>}
      <span class="muted"> in </span><bdi>{{ show(l.partition) }}</bdi>@if (l.kind !== null) {<span class="muted"> ({{ show(l.kind) }})</span>}
    </p>
    @if (l.ownedAs; as o) {
      <div data-testid="owned">
        @if (o.doubt; as doubt) {
          <strong>It may own the object</strong>, as the role <bdi>{{ id(o.role) }}</bdi>. Not known, because:
          <idv-coded-details [items]="[doubt]" [words]="meaning" />
        } @else {
          <strong>It owns the object</strong>, as the role <bdi>{{ id(o.role) }}</bdi>. An owner can give itself again what it took away, whatever the privileges are.
        }
      </div>
    }
    @for (list of lists(); track list.outcome) {
      <div [attr.data-testid]="list.outcome === 'CONFIRMED' ? 'has' : 'open'">
        {{ list.outcome === 'CONFIRMED' ? 'It has:' : 'Not determinable, so neither had nor missing:' }}
        <ul>
          @for (h of list.held; track $index) {
            <li data-testid="held">
              @for (p of h.names; track p) {<span class="code">{{ show(p) }}</span>&ngsp;}
              <span class="tag" [class.tag-candidate]="h.held.currency !== 'CONTEMPORARY'">{{ certainty(h.held) }}</span>
              @if (h.held.by !== null) {
                <div>
                  {{ by(h.held.by) }}@if (h.held.through.length > 0) {, whose privileges it inherits through @for (t of h.held.through; track $index; let last = $last) {<bdi class="ref-id">{{ id(t) }}</bdi>@if (!last) {<span aria-hidden="true"> → </span><span class="visually-hidden">, then </span>}}}
                </div>
              }
              @if (h.held.outcome === 'UNKNOWN') {
                <idv-coded-details [items]="h.held.reasons" [words]="meaning" />
              } @else if (h.held.reasons.length > 0 || h.held.grant !== null) {
                <details>
                  <summary>Reservations ({{ h.held.reasons.length }}) and where this comes from<span class="visually-hidden">, {{ h.names.map(show).join(', ') }} on {{ which() }}</span></summary>
                  <idv-coded-details [items]="h.held.reasons" [words]="meaning" />
                  @if (h.held.grant; as grant) {
                    <p>Grant: <idv-access-ref [ref]="grant" /></p>
                  }
                </details>
              }
            </li>
          }
        </ul>
      </div>
    } @empty {
      <p data-testid="only-owner">No privilege on it is listed. It may be that a rule above gives them, or that the owner took them away from itself.</p>
    }
    @if (l.privileges.length > 0) {
      <details data-testid="questions" (toggle)="opened.set(opened() || $any($event.target).open)">
        <summary>Prepare a question about one privilege<span class="visually-hidden">, {{ which() }}</span></summary>
        @if (opened()) {
          <p class="hint">
            It is asked on the last reading at that moment. Nothing is sent before you press Ask.
            @if (open()) {
              For a privilege that is not determinable the answer can be “Potential”: that question also looks for one step more, and this list does not.
            }
          </p>
          <ul>
            @for (p of l.privileges; track p.privilege) {
              <li><button type="button" data-testid="prepare" (click)="prepare.emit(p.privilege)">{{ show(p.privilege) }}</button></li>
            }
          </ul>
        }
      </details>
    }
  `,
})
export class RoleLineView {
  readonly line = input.required<RoleLine>();
  readonly prepare = output<string>();
  protected readonly opened = signal(false);
  protected readonly show = visible;
  protected readonly id = idOf;
  protected readonly by = byText;
  protected readonly meaning = listMeaning;
  protected readonly which = computed(() => `${visible(this.line().object.nativeId)}${this.line().column === null ? '' : `, column ${this.line().column}`}`);
  protected readonly open = computed(() => this.line().privileges.some((p) => p.outcome === 'UNKNOWN'));
  /** What agrees in all but the name stands together: the seven privileges of an owner are one entry. */
  protected readonly lists = computed(() =>
    (['CONFIRMED', 'UNKNOWN'] as const)
      .map((outcome) => {
        const alike = new Map<string, HeldAlike>();
        for (const held of this.line().privileges.filter((p) => p.outcome === outcome)) {
          const key = JSON.stringify({ ...held, privilege: null });
          const known = alike.get(key) ?? { names: [], held };
          known.names.push(held.privilege);
          alike.set(key, known);
        }
        return { outcome, held: [...alike.values()] };
      })
      .filter((list) => list.held.length > 0),
  );

  protected certainty({ outcome, currency }: HeldPrivilege): string {
    return outcome === 'UNKNOWN' ? 'Not determinable' : currency === 'CONTEMPORARY' ? 'Current evidence' : 'Uncertain evidence';
  }
}

/**
 * What a PostgreSQL role has directly (ADR-056 §13): first what it is and what the list can lack, then what a rule gives on every
 * object, the objects one by one, and what holds for the rest.
 */
@Component({
  selector: 'idv-role-answer',
  imports: [AccessRef, CodedDetails, ListEnd, ListTime, RoleLineView],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let a = answer();
    <section class="panel reach" aria-labelledby="answer-heading" data-testid="role-answer">
      <h3 id="answer-heading">Answer</h3>
      @if (a.superuser === true) {
        <p class="notice" data-testid="superuser">
          <strong>This role is a superuser: it has every privilege on every object.</strong> The list of objects below is empty for this reason, not because it has nothing.
        </p>
      } @else if (a.superuser === null) {
        <p class="notice" data-testid="superuser-unknown">
          <strong>It is not known whether this role is a superuser.</strong> If it is, it has every privilege on every object. What is not listed may still be had.
        </p>
      }
      @if (a.complete) {
        <p data-testid="complete">
          <strong>According to the core, no direct privilege is missing from this list, {{ boundary() }}.</strong>
          @if (undetermined(); as n) {
            <span data-testid="complete-but"> But {{ n }} {{ n === 1 ? 'privilege on it is' : 'privileges on it are' }} not determinable.</span>
          }
          That holds within the limits below. What the role has elsewhere was not asked. The columns of a sequence are not observed: a grant on one of them is not in the list.
        </p>
      } @else {
        <div class="notice" data-testid="incomplete">
          <p><strong>This list can lack privileges: the role may have more than it shows.</strong> It is about what was read {{ boundary() }}, and it is not complete, because:</p>
          <idv-coded-details [items]="a.why" [words]="meaning" />
        </div>
      }
      @if (!a.subjectObserved) {
        <p class="notice" data-testid="not-observed">
          <strong>This role was not observed.</strong> The number may be wrong, or the role may not exist. That nothing is listed says nothing about a real one.
        </p>
      }
      <p data-testid="counts">
        {{ a.lines.length }} {{ a.lines.length === 1 ? 'line' : 'lines' }}, one for each object or column: {{ held() }} {{ held() === 1 ? 'privilege' : 'privileges' }} had, {{ undetermined() }} not determinable.
        Rules for every object of a type: {{ a.everywhere.length }}. Objects not examined: {{ notExamined() }}.
      </p>
      <idv-list-time [at]="a.provenance.evaluatedAt" />
      <p class="hint" data-testid="role-means">
        Only direct access, with what it inherits from other roles and what everybody has. A privilege on a table is of use only with USAGE on its schema and CONNECT on its database,
        and row security can still hide the rows.
      </p>

      <h4>Question answered</h4>
      <dl class="facts" data-testid="asked">
        <dt>Domain and source</dt>
        <dd>{{ show(a.question.domain) }}, <bdi>{{ show(a.question.source) }}</bdi></dd>
        <dt>Role</dt>
        <dd><bdi>{{ show(a.question.subject.nativeId) }}</bdi></dd>
        <dt>Where</dt>
        <dd>{{ a.question.within === null ? 'Everything that is read' : show(a.question.within) }}</dd>
        <dt>Layer</dt>
        <dd>{{ show(layer()) }}</dd>
      </dl>

      <h4>On every object of a type ({{ a.everywhere.length }})</h4>
      <div data-testid="everywhere">
        @if (a.everywhere.length > 0) {
          <p class="hint">Given by a rule of the server. The objects below do not repeat it, and no question is prepared from here: each entry is about many objects.</p>
          <ul class="path">
            @for (e of a.everywhere; track $index) {
              <li data-testid="rule">
                <p>
                  {{ rule(e.rule) }}: <strong>{{ e.privilege === null ? 'every privilege' : show(e.privilege) }}</strong> on {{ type(e.type) }}&ngsp;
                  @if (e.outcome === 'UNKNOWN') {
                    <span class="tag tag-candidate">Not determinable</span>
                  }
                </p>
                @if (e.through.length > 0) {
                  <p>Through @for (t of e.through; track $index; let last = $last) {<bdi class="ref-id">{{ id(t) }}</bdi>@if (!last) {<span aria-hidden="true"> → </span><span class="visually-hidden">, then </span>}}</p>
                }
                @if (e.doubt; as doubt) {
                  <div>It is not known whether the role has it, because: <idv-coded-details [items]="[doubt]" [words]="meaning" /></div>
                }
                <ul>
                  @for (o of e.objects; track o.partition) {
                    <li>
                      <bdi>{{ show(o.partition) }}</bdi>: {{ o.objects }} {{ o.objects === 1 ? 'object' : 'objects' }}@if (e.outcome === 'CONFIRMED') {, {{ o.contemporary }} on current and {{ o.uncertain }} on uncertain evidence}.
                      @if (e.rule !== 'superuser') {
                        On {{ o.otherwise }} of them the role has it without the rule too, by a grant or as the owner.
                      }
                    </li>
                  }
                </ul>
              </li>
            }
          </ul>
        } @else {
          <p>No rule of the server gives this role something on every object of a type.</p>
        }
      </div>

      <h4>Object by object ({{ a.lines.length }})</h4>
      <div data-testid="lines">
        @if (a.lines.length > 0) {
          <p class="hint">What it owns comes first. One way is given for each privilege, the best: taking it away can leave another.</p>
          <ul class="path">
            @for (l of a.lines; track $index) {
              <li data-testid="line"><idv-role-line [line]="l" (prepare)="ask(l, $event)" /></li>
            }
          </ul>
        } @else if (a.superuser === true) {
          <p>None, because a superuser needs none.</p>
        } @else if (stillOpen().length > 0) {
          <p><strong>No object is listed. This does not mean that the role has nothing:</strong></p>
          <ul data-testid="still-open">
            @for (o of stillOpen(); track o) {
              <li>{{ o }}</li>
            }
          </ul>
        } @else {
          <p data-testid="nothing">No direct privilege was found {{ boundary() }}.</p>
        }
      </div>

      <h4>What holds for the rest</h4>
      <div data-testid="partitions">
        @if (a.partitions.length > 0) {
          <p class="hint">A privilege that is on no line and in no rule above is not had, but only where nothing below leaves it open.</p>
          <ul class="path">
            @for (p of a.partitions; track p.partition) {
              <li data-testid="partition">
                <p>
                  <bdi>{{ show(p.partition) }}</bdi> ({{ type(p.type) }}): {{ p.objects }} observed, {{ p.listed }} on a line, {{ p.unreadable }} unreadable, {{ p.notEvaluated }} not examined.
                </p>
                @if (p.why.length > 0) {
                  <strong>Left open, on at least one object:</strong>
                  <ul>
                    @for (w of p.why; track $index) {
                      <li>
                        {{ w.privileges.length === 0 ? 'Every privilege' : w.privileges.map(show).join(', ') }}:
                        <idv-coded-details [items]="[w.reason]" [words]="meaning" />
                      </li>
                    }
                  </ul>
                } @else if (a.superuser !== true) {
                  <p>Nothing is left open: what is not above is not had.</p>
                }
              </li>
            }
          </ul>
        } @else {
          <p>The answer names no part of the source. Nothing follows about any object.</p>
        }
      </div>

      <h4>Other roles it can switch to ({{ a.otherRoles.length }})</h4>
      <div data-testid="other-roles">
        @if (a.otherRoles.length > 0) {
          <p class="notice"><strong>What these roles have is not in the list above.</strong> This role gets it only after SET ROLE.</p>
          <ul class="path">
            @for (o of a.otherRoles; track $index) {
              <li data-testid="other-role">
                @if (o.role; as role) {
                  <idv-access-ref [ref]="role" />&ngsp;
                  @if (o.superuser === true) {
                    <span class="tag tag-severity-high">Superuser</span>
                  } @else if (o.superuser === null) {
                    <span class="tag tag-candidate">Not known whether it is a superuser</span>
                  }
                } @else {
                  A role that nobody can name: it could be any, so there is no question to prepare.
                }
                @if (o.doubt; as doubt) {
                  <div>It is not known whether it can, because: <idv-coded-details [items]="[doubt]" [words]="meaning" /></div>
                }
                @if (reached(o); as p) {
                  <p><button type="button" data-testid="prepare-reach" (click)="prepare.emit(p)">Prepare the question what role <bdi>{{ id(o.role!) }}</bdi> reaches</button></p>
                }
              </li>
            }
          </ul>
        } @else {
          <p>{{ a.superuser === true ? 'None is named: a superuser can act as every role.' : noOther() }}</p>
        }
      </div>

      <idv-list-end [parts]="a" />
    </section>
  `,
})
export class RoleAnswer {
  readonly answer = input.required<RoleReachEvaluation>();
  /** A question for a form of the page. Nothing is sent. */
  readonly prepare = output<Prepared>();

  protected readonly show = visible;
  protected readonly id = idOf;
  protected readonly rule = ruleText;
  protected readonly type = typeText;
  protected readonly meaning = listMeaning;
  protected readonly layer = computed(() => LAYER_TEXT[this.answer().layer] ?? `Layer ${this.answer().layer}`);
  private readonly privileges = computed(() => this.answer().lines.flatMap((l) => l.privileges));
  protected readonly held = computed(() => this.privileges().filter((p) => p.outcome === 'CONFIRMED').length);
  protected readonly undetermined = computed(() => this.privileges().filter((p) => p.outcome === 'UNKNOWN').length);
  protected readonly notExamined = computed(() => this.answer().partitions.reduce((sum, p) => sum + p.notEvaluated, 0));
  protected readonly boundary = computed(() => {
    const { within } = this.answer().question;
    return within === null ? 'in every database and schema that is read' : `in ${visible(within)} and what contains it`;
  });
  /** What keeps "nothing" from being a conclusion. */
  protected readonly stillOpen = computed(() => {
    const { complete, everywhere, subjectObserved } = this.answer();
    return [
      ...(everywhere.length > 0 ? ['Rules for every object of a type are above.'] : []),
      ...(complete ? [] : ['The list is not complete, for the reasons above.']),
      ...(subjectObserved ? [] : ['The role was not observed, so nothing follows for a real one.']),
    ];
  });
  /** That nobody is named says something only where nothing of the source is left open. */
  protected readonly noOther = computed(() => {
    const { subjectObserved, superuser, partitions } = this.answer();
    return subjectObserved && superuser !== null && partitions.length > 0 && partitions.every((p) => p.why.length === 0)
      ? 'None was found.'
      : 'None is named, and it is not known whether there is one.';
  });

  protected ask(line: RoleLine, privilege: string): void {
    const { source, subject } = this.answer().question;
    this.prepare.emit({ ask: 'privilege', question: privilegeQuestion(source, subject.nativeId, line, privilege) });
  }

  protected reached(other: OtherRole): Prepared | null {
    const question = other.role === null ? null : identityQuestion(other.role);
    return question && { ask: 'reach', question };
  }
}
