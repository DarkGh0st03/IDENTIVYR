import { ChangeDetectionStrategy, Component, ElementRef, computed, inject, input, linkedSignal, signal, viewChild } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { AccessHandover } from '../access/access-handover';
import { visible } from '../access/access-text';
import { accountQuestion, identityQuestion } from '../access/lists-prepare';
import { accountName } from '../access/lists-text';
import { pageResource } from '../auth/api-access';
import { listingMoved } from '../governance/governance-api';
import { textOf } from '../governance/governance-text';
import { EvaluationLine, GOVERNANCE_ERRORS, ObjectRefView } from '../governance/governance-ui';
import { ATTEMPT_TEXT } from '../governance/history-text';
import { AttemptReason } from '../governance/history-ui';
import { ApiError } from '../identity/identity-ui';
import { queryText, repeatedParameters } from '../identity/url-state';
import { eventValue, withCurrent } from '../identity/view-model';
import { READING_TEXT } from './credentials-text';
import { ListPlace } from './list-place';
import { MAX_NAME, OUTCOMES, OWNER, OwnersFilter, TYPES, countOf, invalidOwnersFilters, isOwnersPage, ownersRequest, sameRegister } from './owners-api';
import {
  NATURE_TEXT, OUTCOME_TEXT, OWNER_TEXT, TYPE_TEXT, countLines, isPresent, observationText, outcomeNote, outcomeOf, reasonParts, standingsOf, violationText,
  withoutText,
} from './owners-text';
import { OwnedIdentity, OwnersPageDocument } from './owners.models';

/**
 * Who is declared to answer for each non-human identity, as one evaluation saw it (UIR-003), read-only. Which evaluation, and whether it
 * is still the present, come before any name. The text that is searched stays in this page: it can be the name of a person.
 */
@Component({
  selector: 'idv-owners-page',
  imports: [ApiError, AttemptReason, EvaluationLine, ObjectRefView, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>Non-human identities</h2>
    <p class="hint">
      Service accounts, computers, directory users with a service name and PostgreSQL roles, and who is declared to answer for each. A PostgreSQL role
      can be used by a person too. A directory user without a service name is not here.
    </p>
    <form class="filters" role="search" (submit)="$event.preventDefault(); search(typed.value)">
      <label for="owners-source">
        Source
        <select id="owners-source" data-testid="filter-source" (change)="setParam('source', $event)">
          <option value="" [selected]="source() === ''">Any</option>
          @for (s of sources(); track s) {
            <option [value]="s" [selected]="s === source()">{{ show(s) }}</option>
          }
        </select>
      </label>
      <label for="owners-type">
        Type
        <select id="owners-type" data-testid="filter-type" (change)="setParam('type', $event)">
          <option value="" [selected]="type() === ''">Any</option>
          @for (t of types(); track t) {
            <option [value]="t" [selected]="t === type()">{{ show(text(texts.type, t)) }}</option>
          }
        </select>
      </label>
      <label for="owners-outcome">
        Outcome of rule G02
        <select id="owners-outcome" data-testid="filter-outcome" (change)="setParam('outcome', $event)">
          <option value="" [selected]="outcome() === ''">Any</option>
          @for (o of outcomes; track o) {
            <option [value]="o" [selected]="o === outcome()">{{ text(texts.outcome, o) }}</option>
          }
        </select>
      </label>
      <label for="owners-owner">
        Who answers
        <select id="owners-owner" data-testid="filter-owner" (change)="setParam('owner', $event)">
          <option value="" [selected]="owner() === ''">Any</option>
          @for (o of owners; track o) {
            <option [value]="o" [selected]="o === owner()">{{ text(texts.owner, o) }}</option>
          }
        </select>
      </label>
      <label for="owners-name">
        Part of the name of the identity
        <input #typed id="owners-name" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" [attr.maxlength]="maxName" data-testid="filter-name" [value]="name()" aria-describedby="owners-name-hint" />
      </label>
      <button type="submit" data-testid="search">Search</button>
      <button type="button" data-testid="reset" (click)="typed.value = ''; reset()">Reset filters</button>
    </form>
    <p class="hint" id="owners-name-hint">The name is not in the address of this page, so reloading loses it. It does not search for who answers.</p>
    <p class="visually-hidden" role="status" data-testid="announcement">{{ announcement() }}</p>
    @if (repeated().length > 0) {
      <p class="notice" role="status" data-testid="repeated-parameters">
        The address repeats {{ repeated().join(', ') }}: only the first value of each is applied.
      </p>
    }
    <div #results tabindex="-1" role="region" aria-label="Results" data-testid="results">
      @if (invalid().length > 0) {
        <div class="alert" role="alert" data-testid="invalid-filter">
          <strong>Filter not valid</strong>
          <p>The address has a value that does not exist for: {{ invalid().join(', ') }}. Nothing was asked. Reset the filters.</p>
        </div>
      } @else if (moved(); as why) {
        <div class="notice" role="alert" data-testid="listing-moved">
          @if (why === 'expired') {
            <strong>This list expired</strong>
            <p>A list can be continued for 10 minutes from its first page. Start again from there.</p>
          } @else {
            <strong>A new evaluation was recorded</strong>
            <p>What you read so far, with its numbers, is of the one before. Start again from the first page.</p>
          }
          <button type="button" data-testid="first-page" (click)="restart()">From the start</button>
        </div>
      } @else if (page.error()) {
        <idv-api-error [error]="page.error()" [details]="errors" (retry)="again()" />
      } @else if (reading.hasValue()) {
        @if (listing(); as d) {
          @if (d.register; as r) {
            <section [class.notice]="!present()" aria-label="Of when this is" data-testid="standing">
              <p>
                <strong>Who answers, as evaluation {{ r.evaluation }} of {{ r.evaluatedAt }} saw it.</strong>
                Declarations {{ show(r.declarations.id) }}, version {{ r.declarations.version }} <span class="digest">{{ show(r.declarations.digest) }}</span>
              </p>
              @for (s of standings(); track s) {
                <p data-testid="standing-line" [attr.data-standing]="s">
                  @switch (s) {
                    @case ('current') {
                      It is the last evaluation, and no source was read again after it. The core does not know whether the declarations changed since.
                    }
                    @case ('not-of-the-last-evaluation') {
                      <strong>It is not the last evaluation.</strong> The last is {{ d.evaluation?.sequence }}, recorded by an older program that does not save who
                      answers. The findings are of that one, and can differ from this list.
                    }
                    @case ('later-attempt-not-recorded') {
                      @if (r.laterAttempt; as a) {
                        <strong>Somebody tried another evaluation after it</strong>, at {{ a.startedAt }}. {{ show(text(texts.attempt, a.state)) }}.
                        @if (a.reason; as code) {
                          <idv-attempt-reason [code]="code" />
                        }
                        The declarations can have changed.
                      }
                    }
                    @case ('later-attempts-not-known') {
                      <strong>It is not known whether somebody tried another evaluation after it</strong>: too much was recorded since.
                      <a routerLink="/findings/attempts">Every attempt</a>
                    }
                    @case ('sources-changed-since') {
                      <strong>Sources changed after it</strong>, read again or configured differently: {{ r.sourcesChangedSince.map(show).join(', ') }}.
                    }
                    @default {
                      <strong>It is not known whether it is still the present.</strong> The core says <span class="code">{{ show(s) }}</span>, which this console does not
                      know.
                    }
                  }
                </p>
              }
              <p>Somebody declared who answers. Nobody verified it.</p>
              <p>Every row is of that moment too: what was recent can be old now, and an exception can have ended.</p>
            </section>
            <div [class.notice]="partial()" data-testid="coverage">
              @for (s of unread(); track s.source) {
                <p>
                  <strong>{{ show(s.source) }}</strong>: {{ text(texts.reading, s.reading).toLowerCase() }}. Identities can be missing.
                  @for (reason of s.reasons; track $index) {
                    @let p = parts(reason);
                    {{ p.meaning ?? '' }} <span class="code">{{ p.code }}</span> {{ p.place }}
                  }
                </p>
              }
              @for (s of waiting(); track s.source) {
                <p>{{ show(s.source) }}: another reading had not ended when the evaluation ran.</p>
              }
              @if (r.sourcesNotDeclared.length > 0) {
                <p data-testid="sources-not-declared">
                  The declarations do not name {{ notDeclared() }}: the identities there are not in this list.
                </p>
              }
              @if (r.declarationsWithoutIdentity.length > 0) {
                <p>Declared, and not in this list. The command <span class="code">owners-report</span> names them:</p>
                <ul data-testid="without-identity">
                  @for (w of r.declarationsWithoutIdentity; track $index) {
                    <li>{{ show(w.source) }}, {{ w.count }}: {{ without(w.reason) }}</li>
                  }
                </ul>
              }
              @if (!partial() && r.declarationsWithoutIdentity.length === 0) {
                <p>Every declared source was read completely.</p>
              }
            </div>
            <details>
              <summary>The whole register: {{ total() }} {{ total() === 1 ? 'identity' : 'identities' }}</summary>
              <ul data-testid="counts">
                @for (c of counts(); track c.type) {
                  <li>{{ show(text(texts.type, c.type)) }}, {{ c.total }}. {{ c.outcomes }}</li>
                }
              </ul>
            </details>
            <p data-testid="result-count">
              {{ d.matching }} {{ d.matching === 1 ? 'identity' : 'identities' }}{{ filtered() ? ' with these filters' : '' }}, in evaluation {{ r.evaluation }}.
              @if (name() !== '') {
                The name holds “<bdi>{{ show(name()) }}</bdi>”.
              }
              {{ range() }}
            </p>
            @if (d.identities!.length === 0) {
              <p data-testid="empty">
                {{ filtered() ? 'No identity of this evaluation matches these filters.' : 'This evaluation had no such identity.' }} What was not read is not counted.
              </p>
            } @else {
              <div class="table-scroll" tabindex="0" role="region" aria-label="Non-human identities, scrollable">
                <table class="many-columns" data-testid="identities">
                  <thead>
                    <tr>
                      <th scope="col">Identity</th>
                      <th scope="col">Who answers, as declared</th>
                      <th scope="col">Rule G02, in evaluation {{ r.evaluation }}</th>
                      <th scope="col">Observation (UTC)</th>
                    </tr>
                  </thead>
                  <tbody>
                    @for (i of d.identities; track $index) {
                      <tr>
                        <td>
                          <bdi class="ref-id">{{ i.namespace ? show(i.namespace) + ' / ' : '' }}{{ i.name ? show(i.name) : '(name not observed)' }}</bdi>
                          <br /><idv-object-ref [ref]="{ source: i.source, type: i.type, nativeId: i.id }" /> <br /><span class="hint">{{ text(texts.nature, i.nature) }}</span>
                          @if (askable(i); as question) {
                            <br /><button type="button" class="link" data-testid="reaches" (click)="handover.bring({ ask: 'reach', question })">Prepare: what it reaches<span class="visually-hidden">, {{ show(i.name || i.id) }}</span></button>
                          }
                        </td>
                        <td>
                          @if (i.declaredOwner; as who) {
                            Owner <bdi class="ref-id">{{ show(who) }}</bdi>
                          } @else if (i.declaredPerson; as who) {
                            The role of the person <bdi class="ref-id">{{ show(who) }}</bdi>
                          } @else {
                            Nobody is declared
                          }
                        </td>
                        <td>
                          <span class="tag" [class.tag-severity-high]="i.outcome === 'violation'">{{ text(texts.outcome, outcomeOf(i)) }}</span>&ngsp;
                          {{ violation(i) }}
                          @if (i.outcome === 'violation') {
                            @if (i.acceptedUntil) {
                              <br />Accepted until {{ i.acceptedUntil }}. It is still a violation.
                            }
                            <br /><a routerLink="/findings" [queryParams]="{ rule: 'G02', source: i.source }">Findings of G02 in this source</a>
                          }
                          {{ note(outcomeOf(i)) }}
                          @for (reason of i.reasons; track $index) {
                            @let p = parts(reason);
                            <br />{{ p.meaning ?? '' }} <span class="code">{{ p.code }}</span> {{ p.place }}
                          }
                        </td>
                        <td>{{ observation(i) }}</td>
                      </tr>
                    }
                  </tbody>
                </table>
              </div>
            }
            @if (place.later() || d.next !== null) {
              <nav class="pager" aria-label="Pages">
                <button type="button" data-testid="from-start" [disabled]="!place.later()" (click)="restart()">From the start</button>
                <button type="button" data-testid="next" [disabled]="d.next === null" (click)="following(d)">Next</button>
              </nav>
            }
          } @else if (d.evaluation) {
            <div class="notice" data-testid="never-saved">
              <strong>No evaluation has saved who answers</strong>
              <p>
                Evaluation {{ d.evaluation.sequence }} of {{ d.evaluation.evaluatedAt }} was recorded by an older program. The list is here after the next evaluation. Until then nothing is known: this
                does not mean that nobody answers.
              </p>
            </div>
          } @else {
            <idv-evaluation-line [evaluation]="null" />
          }
          <details>
            <summary>What this list does not say</summary>
            <ul data-testid="limits">
              @for (l of d.limits; track $index) {
                <li>{{ show(l) }}</li>
              }
            </ul>
          </details>
        } @else {
          <div class="alert" role="alert" data-testid="malformed">
            <strong>Unexpected response</strong>
            <p>
              The core answered in a form this console does not know, or that contradicts itself or the filters. This is not an empty list: conclude
              nothing from it.
            </p>
            <button type="button" data-testid="first-page" (click)="restartAndAsk()">From the start</button>
          </div>
        }
      } @else {
        <p data-testid="loading">Loading the identities…</p>
      }
    </div>
  `,
})
export class OwnersPage {
  private readonly router = inject(Router);
  protected readonly handover = inject(AccessHandover);
  protected readonly outcomes = OUTCOMES;
  protected readonly owners = OWNER;
  protected readonly maxName = MAX_NAME;
  protected readonly errors = GOVERNANCE_ERRORS;
  protected readonly show = visible;
  protected readonly text = textOf;
  protected readonly parts = reasonParts;
  protected readonly without = withoutText;
  protected readonly outcomeOf = outcomeOf;
  protected readonly note = outcomeNote;
  protected readonly violation = violationText;
  protected readonly observation = observationText;
  protected readonly texts = {
    type: TYPE_TEXT, nature: NATURE_TEXT, outcome: OUTCOME_TEXT, owner: OWNER_TEXT, reading: READING_TEXT, attempt: ATTEMPT_TEXT,
  };

  readonly source = input('', { transform: queryText });
  readonly type = input('', { transform: queryText });
  readonly outcome = input('', { transform: queryText });
  readonly owner = input('', { transform: queryText });
  /** Only here: not in the address, nor in the history of the browser. */
  protected readonly name = signal('');

  private readonly params = toSignal(inject(ActivatedRoute).queryParamMap);
  protected readonly repeated = computed(() => {
    const params = this.params();
    return params ? repeatedParameters(params, ['source', 'type', 'outcome', 'owner']) : [];
  });

  private readonly filter = computed<OwnersFilter>(
    () => ({ source: this.source(), type: this.type(), outcome: this.outcome(), owner: this.owner() }),
    { equal: (a, b) => a.source === b.source && a.type === b.type && a.outcome === b.outcome && a.owner === b.owner },
  );
  protected readonly invalid = computed(() => invalidOwnersFilters(this.filter()));
  protected readonly filtered = computed(() => Object.values(this.filter()).some((v) => v !== '') || this.name() !== '');

  private readonly about = computed(() => ({ filter: this.filter(), name: this.name() }));
  protected readonly place = new ListPlace(() => this.about());
  protected readonly page = pageResource<OwnersPageDocument>(() =>
    this.invalid().length > 0 ? undefined : ownersRequest(this.filter(), this.name(), this.place.now().cursor),
  );
  protected readonly reading = this.page.resource;
  protected readonly listing = computed(() => {
    const value: unknown = this.reading.hasValue() ? this.reading.value() : null;
    return isOwnersPage(value, this.filter(), this.name(), this.place.now()) ? value : null;
  });
  private readonly register = computed(() => this.listing()?.register ?? null);
  protected readonly present = computed(() => isPresent(this.register()!));
  protected readonly standings = computed(() => standingsOf(this.register()!));
  protected readonly unread = computed(() => (this.register()?.sources ?? []).filter((s) => s.reading !== 'complete'));
  protected readonly waiting = computed(() => (this.register()?.sources ?? []).filter((s) => s.runNotPublishedYet !== null));
  protected readonly notDeclared = computed(() => (this.register()?.sourcesNotDeclared ?? []).map((s) => `${visible(s.source)} (${visible(s.connectorType)})`).join(', '));
  protected readonly partial = computed(() => this.unread().length + this.waiting().length + (this.register()?.sourcesNotDeclared.length ?? 0) > 0);
  protected readonly counts = computed(() => countLines(this.register()?.counts ?? {}));
  protected readonly total = computed(() => countOf(this.register()?.counts ?? {}, '', ''));
  protected readonly moved = computed(() => listingMoved(this.page.error(), this.place.now().cursor));
  protected readonly range = computed(() => {
    const { before } = this.place.now();
    const shown = this.listing()?.identities?.length ?? 0;
    return shown === 0 ? '' : `Here from ${before + 1} to ${before + shown}.`;
  });

  /** Of the whole register, and what the address asks for. */
  protected readonly sources = linkedSignal<readonly string[], readonly string[]>({
    source: () => (this.register()?.sources ?? []).filter((s) => s.types.some((t) => t !== 'hr.employee')).map((s) => s.source),
    computation: (seen, previous) => withCurrent([...new Set([...(previous?.value ?? []), ...seen])].sort(), this.source()),
  });
  protected readonly types = computed(() => withCurrent([...new Set([...TYPES, ...Object.keys(this.register()?.counts ?? {})])].sort(), this.type()));

  /** Said by a region that is always there. Errors are alerts of their own. */
  protected readonly announcement = computed(() => {
    if (this.invalid().length > 0 || this.page.error()) {
      return '';
    }
    if (!this.reading.hasValue()) {
      return 'Loading the identities';
    }
    const d = this.listing();
    return d === null ? ''
      : d.register === null ? 'No evaluation has saved who answers'
      : `${d.matching} ${d.matching === 1 ? 'identity' : 'identities'}. ${this.range()}${isPresent(d.register) ? '' : ' It may no longer be the present.'}`;
  });

  /** Always there: the button that was pressed can go away with the old rows, and the focus must not go with it. */
  private readonly results = viewChild.required<ElementRef<HTMLElement>>('results');

  /** The question about what it reaches, for its form. Of an account of Kubernetes the core wants the name, and here there is one. */
  protected askable(i: OwnedIdentity) {
    if (i.type === 'k8s.service-account') {
      return i.name === '' || i.namespace === '' ? null : accountQuestion(i.source, accountName(i.namespace, i.name));
    }
    return identityQuestion({ source: i.source, type: i.type, nativeId: i.id });
  }

  protected setParam(name: string, event: Event): void {
    const value = eventValue(event);
    void this.router.navigate([], { queryParams: { [name]: value === '' ? null : value }, queryParamsHandling: 'merge' });
  }

  protected search(text: string): void {
    this.results().nativeElement.focus();
    if (text === this.name()) {
      this.restartAndAsk();
    } else {
      this.name.set(text);
    }
  }

  protected reset(): void {
    this.name.set('');
    void this.router.navigate([], { queryParams: {} });
  }

  protected following(d: OwnersPageDocument): void {
    if (d.next !== null) {
      this.results().nativeElement.focus();
      this.place.following(d.next, d.identities?.length ?? 0, sameRegister(d));
    }
  }

  protected restart(): void {
    this.results().nativeElement.focus();
    this.place.restart();
  }

  /** From a later page the first is another request. The first page itself is asked for again. */
  protected restartAndAsk(): void {
    const later = this.place.later();
    this.restart();
    if (!later && this.invalid().length === 0) {
      this.page.retry();
    }
  }

  protected again(): void {
    this.results().nativeElement.focus();
    this.page.retry();
  }
}
