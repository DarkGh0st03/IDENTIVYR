import { ChangeDetectionStrategy, Component, ElementRef, computed, input, linkedSignal, output, signal, viewChild } from '@angular/core';
import { AccessDomain, AccessQuestion, InverseAccessQuestion } from './access.models';
import type { GroupQuestion } from './lists-prepare';

export const DIRECTORY_DOMAIN = 'active-directory-membership';

const TYPE_LABEL: Readonly<Record<string, string>> = {
  'ad.user': 'User',
  'ad.computer': 'Computer',
  'ad.group': 'Group',
  'ad.foreign-security-principal': 'Principal of another domain',
  'ad.contact': 'Contact',
};

/**
 * The form of a question about membership in an Active Directory group (ADR-050, ADR-056 §2 and §5): of one account or
 * group, by objectGUID, or of a person, by the identifier of the identity API. Sources and types are those the API
 * declares. As in the other forms, text is sent exactly as written and checked by the core, and the browser neither keeps
 * it nor puts it in an address.
 */
@Component({
  selector: 'idv-directory-question',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form class="question-form" autocomplete="off" data-testid="question-form" (submit)="submit($event)" (input)="edited.emit()" (change)="edited.emit()">
      <div class="filters">
        <label for="access-source">
          Source
          <select id="access-source" required data-testid="source" (change)="source.set(value($event))">
            <option value="" [selected]="source() === ''">Choose a source</option>
            @for (s of domain().sources; track s) {
              <option [value]="s" [selected]="s === source()">{{ s }}</option>
            }
          </select>
        </label>
        @if (!inverse()) {
          <label for="access-kind">
            Whose membership
            <select id="access-kind" required data-testid="subject-kind" (change)="kind.set(value($event))">
              @for (k of kinds(); track k) {
                <option [value]="k" [selected]="k === kind()">{{ k === 'person' ? 'A person, through their account' : 'An account or a group' }}</option>
              }
            </select>
          </label>
        }
      </div>
      @if (!inverse()) {
        <div class="filters">
          @if (kind() === 'person') {
            <label for="access-person">
              Identity
              <input id="access-person" class="wide" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="access-subject-hint" data-testid="person" [value]="person()" (input)="person.set(value($event))" />
            </label>
          } @else {
            <label for="access-account-type">
              Type
              <select id="access-account-type" required data-testid="account-type" (change)="type.set(value($event))">
                <option value="" [selected]="type() === ''">Choose a type</option>
                @for (t of domain().subjects.accountTypes ?? []; track t) {
                  <option [value]="t" [selected]="t === type()">{{ label(t) }}</option>
                }
              </select>
            </label>
            <label for="access-account">
              objectGUID
              <input id="access-account" class="wide" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="access-subject-hint" data-testid="account" [value]="account()" (input)="account.set(value($event))" />
            </label>
          }
        </div>
        <p class="hint" id="access-subject-hint" data-testid="subject-hint">
          @if (kind() === 'person') {
            The identifier of the person, such as <code>idv-identity:v1:…</code>, as the Identities page shows it. The core answers only if
            current evidence links the person to exactly one account of this source, and the answer is about that account.
          } @else {
            In lower case, as the Principals page shows it as the native identifier. A name is not accepted.
          }
        </p>
      }
      <div class="filters">
        <label for="access-group">
          objectGUID of the group
          <input id="access-group" class="wide" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="access-group-hint" data-testid="group" [value]="group()" (input)="group.set(value($event))" />
        </label>
      </div>
      <p class="hint" id="access-group-hint">
        The question is {{ inverse() ? 'whose membership' : 'whether' }} the directory stores{{ inverse() ? '' : ' this membership' }}, direct or
        through other groups. It is not what the group gives access to.
      </p>
      @if (spaced()) {
        <p class="notice" role="status" data-testid="spaces">A value begins or ends with a space. It is sent as written.</p>
      }
      <button #askButton type="submit" data-testid="ask" [attr.aria-disabled]="busy() ? 'true' : null">Ask</button>
    </form>
  `,
})
export class DirectoryQuestion {
  readonly domain = input.required<AccessDomain>();
  /** Asks who has the access instead of whether one subject has it: the subject and what is supposed about it go away. */
  readonly inverse = input(false);
  /** An evaluation is running: a new question waits for its end or its cancellation. */
  readonly busy = input(false);
  readonly ask = output<AccessQuestion | InverseAccessQuestion>();
  readonly edited = output<void>();

  private readonly askButton = viewChild.required<ElementRef<HTMLButtonElement>>('askButton');

  /** For the page: where the keyboard goes when the control that had the focus disappears. */
  focusAsk(): void {
    this.askButton().nativeElement.focus();
  }

  /** Holds this question and nothing that was there before. */
  fill({ source, type, account, group }: GroupQuestion): void {
    this.source.set(source);
    this.kind.set('account');
    this.person.set('');
    this.type.set(type);
    this.account.set(account);
    this.group.set(group);
  }

  /** The only source, if there is one; a choice between several is the administrator's. */
  protected readonly source = linkedSignal<readonly string[], string>({
    source: () => this.domain().sources,
    computation: (sources, previous) =>
      previous && sources.includes(previous.value) ? previous.value : sources.length === 1 ? sources[0] : '',
  });
  /** The kinds of subject the core declares and this form can write. */
  protected readonly kinds = computed(() => this.domain().subjects.kinds.filter((k) => k === 'account' || k === 'person'));
  protected readonly kind = linkedSignal<readonly string[], string>({
    source: () => this.kinds(),
    computation: (kinds, previous) => (previous && kinds.includes(previous.value) ? previous.value : (kinds[0] ?? '')),
  });
  protected readonly type = signal('');
  protected readonly account = signal('');
  protected readonly person = signal('');
  protected readonly group = signal('');
  protected readonly spaced = computed(() =>
    [this.inverse() ? '' : this.kind() === 'person' ? this.person() : this.account(), this.group()].some((v) => v !== v.trim()),
  );

  protected label(type: string): string {
    return Object.hasOwn(TYPE_LABEL, type) ? `${TYPE_LABEL[type]} (${type})` : type;
  }

  protected value(event: Event): string {
    return (event.target as HTMLInputElement | HTMLSelectElement).value;
  }

  protected submit(event: Event): void {
    event.preventDefault(); // a native submission would put the page through a navigation
    if (this.busy()) {
      return;
    }
    const asked = {
      domain: this.domain().domain,
      source: this.source(),
      request: { action: 'member', type: 'ad.group', nativeId: this.group() },
    };
    this.ask.emit(
      this.inverse()
        ? { format: 'inverse-access-question/1', ...asked }
        : {
            format: 'access-question/1',
            ...asked,
            subject:
              this.kind() === 'person'
                ? { kind: 'person', identityId: this.person() }
                : { kind: 'account', type: this.type(), nativeId: this.account() },
            hypotheses: {}, // the domain has none
          },
    );
  }
}
