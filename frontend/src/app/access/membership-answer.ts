import { ChangeDetectionStrategy, Component, computed, input, output } from '@angular/core';
import { AccessRef, CodedDetails } from './access-answer';
import { LAYER_TEXT, visible } from './access-text';
import { ListEnd, ListTime } from './list-parts';
import { idOf, listMeaning } from './lists-text';
import { GroupLine, MembershipReachEvaluation } from './lists.models';
import { Prepared } from './lists-prepare';

const HOW: Readonly<Record<string, string>> = { direct: 'Directly', 'primary-group': 'As its primary group', nested: 'Through other groups' };

/** The groups of an account, a computer or a group (ADR-056 §13). What the groups permit was not observed, and that is the first thing the page says. */
@Component({
  selector: 'idv-membership-answer',
  imports: [AccessRef, CodedDetails, ListEnd, ListTime],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let a = answer();
    @let g = a.groups;
    <section class="panel reach" aria-labelledby="answer-heading" data-testid="membership-answer">
      <h3 id="answer-heading">Answer</h3>
      <p class="notice" data-testid="elsewhere">
        <strong>These are groups, not permissions.</strong> What the groups permit, in the directory or in any other system, was not observed. Nothing here says that they permit
        something, or nothing.
      </p>
      @if (!a.subjectObserved) {
        <p class="notice" data-testid="not-observed">
          <strong>Nothing observed names this identifier.</strong> It may be wrong, or the account may not exist. That no group is listed says nothing about a real one.
        </p>
      }
      <div data-testid="incomplete">
        <p><strong>There can be other groups:</strong></p>
        <idv-coded-details [items]="a.why" [words]="meaning" />
      </div>
      <p data-testid="counts">
        Of {{ g.known }} {{ g.known === 1 ? 'group' : 'groups' }} observed: in {{ confirmed().length }}, and of {{ g.undecided }} it cannot be determined.
      </p>
      <idv-list-time [at]="a.provenance.evaluatedAt" />

      <h4>Question answered</h4>
      <dl class="facts" data-testid="asked">
        <dt>Domain and source</dt>
        <dd>{{ show(a.question.domain) }}, <bdi>{{ show(a.question.source) }}</bdi></dd>
        <dt>Account, computer or group</dt>
        <dd>{{ show(a.question.subject.type) }} <bdi>{{ show(a.question.subject.nativeId) }}</bdi></dd>
        <dt>Layer</dt>
        <dd>{{ show(layer()) }}</dd>
      </dl>

      @for (list of lists(); track list.id) {
        <h4>{{ list.title }} ({{ list.lines.length }})</h4>
        <div [attr.data-testid]="list.id">
          @if (list.lines.length > 0) {
            @if (list.id === 'unknown') {
              <p class="notice"><strong>These are neither a membership nor a missing one.</strong> Some membership leads to each of them, and it is not known whether it holds.</p>
            } @else {
              <p class="hint">One way is given for each group, the shortest on the best evidence: taking it away can leave another.</p>
            }
            <ul class="path">
              @for (l of list.lines; track l.group.nativeId) {
                <li data-testid="line">
                  <p>
                    <idv-access-ref [ref]="l.group" />&ngsp;
                    <span class="tag" [class.tag-candidate]="l.currency !== 'CONTEMPORARY'" data-testid="certainty">{{ certainty(l) }}</span>
                  </p>
                  <p data-testid="how">
                    {{ how(l.how) }}@if (l.through.length > 0) {: @for (t of l.through; track $index; let last = $last) {<bdi class="ref-id">{{ id(t) }}</bdi>@if (!last) {<span aria-hidden="true"> → </span><span class="visually-hidden">, then </span>}}}
                  </p>
                  @if (l.reasons.length > 0) {
                    <div data-testid="reasons">
                      {{ l.outcome === 'UNKNOWN' ? 'Why it cannot be determined:' : 'Reservations:' }}
                      <idv-coded-details [items]="l.reasons" [words]="meaning" />
                    </div>
                  } @else if (l.currency !== 'CONTEMPORARY') {
                    <p>The core gave no reason.</p>
                  }
                  <button type="button" data-testid="prepare" (click)="ask(l)">Prepare the question about this group<span class="visually-hidden">, {{ id(l.group) }}</span></button>
                </li>
              }
            </ul>
          } @else if (list.id === 'unknown') {
            <p>No membership in doubt leads to a group.</p>
          } @else if (g.undecided > 0 || !a.subjectObserved) {
            <p><strong>No group is confirmed. This does not mean that it is in none.</strong> {{ g.undecided > 0 ? 'Of ' + g.undecided + ' it cannot be determined.' : 'Nothing was observed of it.' }}</p>
          } @else {
            <p>In none of the {{ g.known }} groups that were observed.</p>
          }
        </div>
      }

      <h4>Groups left open ({{ g.undecided }})</h4>
      <div data-testid="open-groups">
        @if (g.undecided > 0) {
          <p class="notice">
            <strong>It may or may not be in these.</strong> In every other observed group that is on no line it is not a member.
          </p>
          @if (g.causes.length > 0) {
            <p>Why, where one group can have several causes:</p>
            <ul data-testid="causes">
              @for (c of g.causes; track $index) {
                <li>
                  {{ c.groups }} {{ c.groups === 1 ? 'group' : 'groups' }}:
                  <idv-coded-details [items]="[c.reason]" [words]="meaning" />
                </li>
              }
            </ul>
          }
          @if (g.onlyCounted) {
            <p data-testid="only-counted">They are more than an answer names, so the core only counts them. To know about one, ask about that group.</p>
          } @else {
            <details>
              <summary>Which groups ({{ g.undecidedGroups.length }})</summary>
              <ul class="path">
                @for (r of g.undecidedGroups; track $index) {
                  <li><idv-access-ref [ref]="r" /></li>
                }
              </ul>
            </details>
          }
        } @else {
          <p>In every observed group that is on no line it is not a member.</p>
        }
      </div>

      <idv-list-end [parts]="a" />
    </section>
  `,
})
export class MembershipAnswer {
  readonly answer = input.required<MembershipReachEvaluation>();
  /** A question for a form of the page. Nothing is sent. */
  readonly prepare = output<Prepared>();

  protected readonly show = visible;
  protected readonly id = idOf;
  protected readonly meaning = listMeaning;
  protected readonly layer = computed(() => LAYER_TEXT[this.answer().layer] ?? `Layer ${this.answer().layer}`);
  protected readonly confirmed = computed(() => this.answer().lines.filter((l) => l.outcome === 'CONFIRMED'));
  protected readonly lists = computed(() => [
    { id: 'confirmed', title: 'Member of', lines: this.confirmed() },
    { id: 'unknown', title: 'Not determinable', lines: this.answer().lines.filter((l) => l.outcome === 'UNKNOWN') },
  ]);

  protected how(how: string): string {
    return HOW[how] ?? visible(how);
  }

  protected certainty({ outcome, currency }: GroupLine): string {
    return outcome === 'UNKNOWN' ? 'Not determinable' : currency === 'CONTEMPORARY' ? 'Member, on current evidence' : 'Member, on uncertain evidence';
  }

  protected ask(line: GroupLine): void {
    const { source, subject } = this.answer().question;
    this.prepare.emit({ ask: 'group', question: { source, type: subject.type, account: subject.nativeId, group: line.group.nativeId } });
  }
}
