import { ChangeDetectionStrategy, Component, ElementRef, computed, input, output, signal, viewChild } from '@angular/core';
import { visible } from '../access/access-text';
import { Criteria, FIELDS, KNOWN_ACTIONS, KNOWN_TARGET_TYPES, NO_CRITERIA, Search, isPublic, isSearch, isWhole, problems } from './audit-search';
import { eventNumber } from './audit-api';
import { FIELD_TEXT, outcomeText } from './audit-text';

/** The fields of a search in the ledger. Nothing is asked until the form is sent, and a value that no event can have is not asked. */
@Component({
  selector: 'idv-audit-search-form',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form #form class="filters" autocomplete="off" data-testid="search-form" (submit)="submit($event)">
      <label for="search-recordClass">
        Records
        <select id="search-recordClass" data-testid="search-recordClass" data-field="recordClass">
          <option value="AUDIT" [selected]="shown().recordClass !== 'EVIDENCE'">Audit events</option>
          <option value="EVIDENCE" [selected]="shown().recordClass === 'EVIDENCE'">Evidence: corrections and evaluations</option>
        </select>
      </label>
      <label for="search-eventType">
        Action
        <input id="search-eventType" class="wide" data-testid="search-eventType" data-field="eventType" list="search-actions" [value]="shown().eventType" autocomplete="off" autocapitalize="none" spellcheck="false" [attr.aria-describedby]="described()" />
        <datalist id="search-actions">
          @for (a of actions; track a) {
            <option [value]="a"></option>
          }
        </datalist>
      </label>
      <label for="search-outcome">
        Outcome
        <select id="search-outcome" data-testid="search-outcome" data-field="outcome">
          <option value="" [selected]="shown().outcome === ''">Any</option>
          @for (o of outcomes; track o) {
            <option [value]="o" [selected]="shown().outcome === o">{{ outcome(o) }} ({{ o }})</option>
          }
        </select>
      </label>
      <label for="search-actorId">
        By: identifier
        <input id="search-actorId" class="wide" data-testid="search-actorId" data-field="actorId" [value]="shown().actorId" autocomplete="off" autocapitalize="none" spellcheck="false" [attr.aria-describedby]="described()" />
      </label>
      <label for="search-targetType">
        On: kind
        <input id="search-targetType" data-testid="search-targetType" data-field="targetType" list="search-kinds" [value]="shown().targetType" autocomplete="off" autocapitalize="none" spellcheck="false" [attr.aria-describedby]="described()" />
        <datalist id="search-kinds">
          @for (k of kinds; track k) {
            <option [value]="k"></option>
          }
        </datalist>
      </label>
      <label for="search-targetId">
        On: identifier
        <input id="search-targetId" class="wide" data-testid="search-targetId" data-field="targetId" [value]="shown().targetId" autocomplete="off" autocapitalize="none" spellcheck="false" [attr.aria-describedby]="described()" />
      </label>
      <label for="search-correlationId">
        Correlation
        <input id="search-correlationId" class="wide" data-testid="search-correlationId" data-field="correlationId" [value]="shown().correlationId" autocomplete="off" autocapitalize="none" spellcheck="false" [attr.aria-describedby]="described()" />
      </label>
      <label for="search-occurredFrom">
        From (UTC)
        <input id="search-occurredFrom" type="datetime-local" step="1" data-testid="search-occurredFrom" data-field="occurredFrom" [value]="local(shown().occurredFrom)" [attr.aria-describedby]="described()" />
      </label>
      <label for="search-occurredBefore">
        Before (UTC)
        <input id="search-occurredBefore" type="datetime-local" step="1" data-testid="search-occurredBefore" data-field="occurredBefore" [value]="local(shown().occurredBefore)" [attr.aria-describedby]="described()" />
      </label>
      <label for="search-after">
        After event number (optional)
        <input id="search-after" data-testid="search-after" inputmode="numeric" [value]="search()?.after || ''" autocomplete="off" [attr.aria-describedby]="described()" />
      </label>
      <fieldset class="filters" data-testid="search-viewed" aria-describedby="search-viewed-hint">
        <legend>Who looked at an account, a group or a person</legend>
        <p id="search-viewed-hint" class="hint">
          Fill in the three fields of the object, or the person. Copy the identifiers from the source or from the page of the account: one that is misspelt, or
          written with other capitals, finds nothing.
        </p>
        <label for="search-objectSource">
          Source
          <input id="search-objectSource" class="wide" data-testid="search-objectSource" data-field="objectSource" [value]="shown().objectSource" autocomplete="off" autocapitalize="none" spellcheck="false" [attr.aria-describedby]="described()" />
        </label>
        <label for="search-objectType">
          Type, such as ad.user
          <input id="search-objectType" class="wide" data-testid="search-objectType" data-field="objectType" [value]="shown().objectType" autocomplete="off" autocapitalize="none" spellcheck="false" [attr.aria-describedby]="described()" />
        </label>
        <label for="search-objectNativeId">
          Identifier in the source
          <input id="search-objectNativeId" class="wide" data-testid="search-objectNativeId" data-field="objectNativeId" [value]="shown().objectNativeId" autocomplete="off" autocapitalize="none" spellcheck="false" [attr.aria-describedby]="described()" />
        </label>
        <label for="search-objectIdentity">
          Or a person: identifier, idv-identity:v1:…
          <input id="search-objectIdentity" class="wide" data-testid="search-objectIdentity" data-field="objectIdentity" [value]="shown().objectIdentity" autocomplete="off" autocapitalize="none" spellcheck="false" [attr.aria-describedby]="described()" />
        </label>
      </fieldset>
      <button type="submit" data-testid="search">Search</button>
      <button type="button" data-testid="clear-search" (click)="clear()">Clear the search</button>
    </form>
    @if (wrong().length > 0) {
      <p id="search-problem" class="alert" role="alert" data-testid="search-problem">
        No event can match: {{ wrong().join(', ') }}. Values are compared whole, as the core recorded them. Nothing was asked.
      </p>
    } @else if (mixed()) {
      <p id="search-problem" class="alert" role="alert" data-testid="search-problem">
        To find who looked at an object, fill in its source, type and identifier, or only the person. Choose the audit events, and leave the kind and the identifier
        under "On" empty. Nothing was asked.
      </p>
    } @else if (empty()) {
      <p id="search-problem" class="alert" role="alert" data-testid="search-problem">Fill in at least one field, or choose the evidence. Nothing was asked.</p>
    }
    <ul class="hint" data-testid="search-hints">
      <li>An event has to match every field. The time is the one that the event declares. The content of the events is not searched.</li>&ngsp;
      <li>The core records each search with the names of its fields, and not with their values.</li>&ngsp;
      <li>
        With an identifier, a correlation, or an action or kind that is not suggested, the search stays in this page and not in its address: loading the page
        again shows the list without it.
      </li>
    </ul>
  `,
})
export class AuditSearchForm {
  /** The search that is shown, or null. */
  readonly search = input.required<Search | null>();
  readonly searched = output<Search & { inAddress: boolean }>();
  readonly cleared = output<void>();

  protected readonly actions = KNOWN_ACTIONS;
  protected readonly kinds = KNOWN_TARGET_TYPES;
  protected readonly outcomes = ['SUCCESS', 'DENIED', 'FAILURE'];
  protected readonly outcome = (o: string) => (o === 'SUCCESS' ? `${outcomeText(o)}, or step recorded` : outcomeText(o));
  protected readonly show = visible;
  protected readonly shown = computed(() => this.search()?.criteria ?? NO_CRITERIA);
  protected readonly wrong = signal<string[]>([]);
  protected readonly empty = signal(false);
  /** Half an object, or one with a field that does not go with it. */
  protected readonly mixed = signal(false);
  protected readonly described = computed(() => (this.wrong().length > 0 || this.empty() || this.mixed() ? 'search-problem' : null));
  private readonly form = viewChild.required<ElementRef<HTMLFormElement>>('form');

  /** As the field of the browser writes it: without the zone. */
  protected local(time: string): string {
    return time.replace(/Z$/, '');
  }

  protected submit(event: Event): void {
    event.preventDefault();
    const fields = [...this.form().nativeElement.querySelectorAll<HTMLInputElement | HTMLSelectElement>('[data-field]')];
    const criteria = Object.fromEntries(fields.map((f) => [f.dataset['field'], this.typed(f)])) as unknown as Criteria;
    const typed = this.form().nativeElement.querySelector<HTMLInputElement>('#search-after')!.value.trim();
    const after = typed === '' ? 0 : eventNumber(typed);
    // Half a date is an empty value for the browser, and leaving it out would search more than was meant.
    const half = fields.filter((f) => f.validity.badInput).map((f) => f.dataset['field'] as keyof Criteria);
    const wrong = [...problems(criteria), ...half];
    this.wrong.set([...FIELDS.filter((f) => wrong.includes(f)).map((f) => FIELD_TEXT[f]), ...(after === null ? ['After event number'] : [])]);
    this.empty.set(this.wrong().length === 0 && !isSearch(criteria));
    this.mixed.set(this.wrong().length === 0 && !isWhole(criteria));
    if (after !== null && this.wrong().length === 0 && !this.empty() && !this.mixed()) {
      this.searched.emit({ criteria, after, inAddress: isPublic(criteria) });
    }
  }

  private typed(field: HTMLInputElement | HTMLSelectElement): string {
    const value = field.value.trim();
    return field.type !== 'datetime-local' || value === '' ? value : `${value}${value.length === 16 ? ':00' : ''}Z`;
  }

  protected clear(): void {
    this.form().nativeElement.reset();
    this.wrong.set([]);
    this.empty.set(false);
    this.mixed.set(false);
    this.cleared.emit();
  }
}
