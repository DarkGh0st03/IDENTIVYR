import { ChangeDetectionStrategy, Component, ElementRef, computed, input, linkedSignal, output, signal, viewChild } from '@angular/core';
import { AccessDomain } from './access.models';
import { DIRECTORY_DOMAIN } from './directory-question';
import { KUBERNETES_DOMAIN } from './kubernetes-question';
import { accountName } from './lists-text';
import { ListQuestion } from './lists.models';
import { IdentityQuestion } from './lists-prepare';
import { POSTGRESQL_DOMAIN } from './postgresql-question';

type Field = 'role' | 'within' | 'account' | 'namespace' | 'name';
const EMPTY: Readonly<Record<Field, string>> = { role: '', within: '', account: '', namespace: '', name: '' };

/** The principals of a directory whose groups can be listed. */
const TYPES: Readonly<Record<string, string>> = { 'ad.user': 'User', 'ad.computer': 'Computer', 'ad.group': 'Group' };

/**
 * The form of a question about one identity as a whole (ADR-056 §13 and §14): what a PostgreSQL role has, which groups a principal of a
 * directory is in, and whom a service account or a role could become. As in the other forms, the browser keeps nothing of what is typed.
 */
@Component({
  selector: 'idv-identity-question',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form class="question-form" autocomplete="off" data-testid="question-form" (submit)="submit($event)" (input)="edited.emit()" (change)="edited.emit()">
      <ul class="hint" data-testid="list-scope">
        @if (asks() === 'steps') {
          <li>Every line of the answer is a possibility that nobody tried, with what it still needs.</li>
          @if (kubernetes()) {
            <li>Only for service accounts, and only two steps: running a pod as another account, and impersonating one.</li>
          } @else {
            <li>Only two steps: SET ROLE, and granting itself a role that it administers.</li>
          }
          <li>What somebody reached could do is another question.</li>
        } @else if (directory()) {
          <li>Which groups it is in, and not what the groups permit.</li>
          <li>For an account, a computer or a group. For a person, ask about each of their accounts.</li>
        } @else {
          <li>Only direct access, with what the role inherits and what everybody has. What it could get with SET ROLE is not in the list.</li>
          <li>Databases, schemas, tables, views, sequences and columns.</li>
        }
        <li>Only the last reading of the source.</li>
      </ul>
      <div class="filters">
        <label for="identity-source">
          Source
          <select id="identity-source" required data-testid="source" (change)="source.set(value($event))">
            <option value="" [selected]="source() === ''">Choose a source</option>
            @for (s of domain().sources; track s) {
              <option [value]="s" [selected]="s === source()">{{ s }}</option>
            }
          </select>
        </label>
        @if (kubernetes()) {
          <label for="identity-namespace">
            Namespace of the service account
            <input id="identity-namespace" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" data-testid="account-namespace" [value]="text().namespace" (input)="set('namespace', $event)" />
          </label>
          <label for="identity-name">
            Name of the service account
            <input id="identity-name" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" data-testid="account-name" [value]="text().name" (input)="set('name', $event)" />
          </label>
        } @else if (directory()) {
          <label for="identity-type">
            Type
            <select id="identity-type" required data-testid="account-type" (change)="type.set(value($event))">
              <option value="" [selected]="type() === ''">Choose a type</option>
              @for (t of types; track t[0]) {
                <option [value]="t[0]" [selected]="t[0] === type()">{{ t[1] }} ({{ t[0] }})</option>
              }
            </select>
          </label>
          <label for="identity-account">
            objectGUID
            <input id="identity-account" class="wide" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="identity-hint" data-testid="account" [value]="text().account" (input)="set('account', $event)" />
          </label>
        } @else {
          <label for="identity-role">
            Role OID
            <input id="identity-role" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="identity-hint" data-testid="role" [value]="text().role" (input)="set('role', $event)" />
          </label>
          @if (asks() === 'reach') {
            <label for="identity-within">
              Look within one part (empty: everything that is read)
              <input id="identity-within" class="wide" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="identity-within-hint" data-testid="within" [value]="text().within" (input)="set('within', $event)" />
            </label>
          }
        }
      </div>
      @if (directory()) {
        <p class="hint" id="identity-hint">In lower case, as the Principals page shows it as the native identifier. A name is not accepted.</p>
      } @else if (!kubernetes()) {
        <p class="hint" id="identity-hint">The number that identifies the role, not its name. The Principals page shows it as the native identifier of the role.</p>
        @if (asks() === 'reach') {
          <p class="hint" id="identity-within-hint">
            Write <code>database:app</code> or <code>schema:app.sales</code>. What contains it counts too. Only within one part can the core say that the list is complete.
          </p>
        }
      }
      @if (spaced()) {
        <p class="notice" role="status" data-testid="spaces">A value begins or ends with a space. It is sent as written, and names another object.</p>
      }
      <button #askButton type="submit" data-testid="ask" [attr.aria-disabled]="busy() ? 'true' : null">Ask</button>
    </form>
  `,
})
export class IdentityQuestionForm {
  readonly domain = input.required<AccessDomain>();
  readonly asks = input.required<'reach' | 'steps'>();
  /** An evaluation is running: a new question waits for its end or its cancellation. */
  readonly busy = input(false);
  readonly ask = output<ListQuestion>();
  readonly edited = output<void>();

  private readonly askButton = viewChild.required<ElementRef<HTMLButtonElement>>('askButton');

  /** For the page: where the keyboard goes when the control that had the focus disappears. */
  focusAsk(): void {
    this.askButton().nativeElement.focus();
  }

  /** Holds this identity and nothing that was there before. */
  fill({ source, subject }: IdentityQuestion): void {
    this.source.set(source);
    this.type.set(subject.kind === 'account' ? subject.type : '');
    const [namespace, name] = subject.kind === 'user' ? subject.name.split(':').slice(2) : ['', ''];
    this.text.set({
      ...EMPTY, namespace, name, role: subject.kind === 'role' ? subject.nativeId : '', account: subject.kind === 'account' ? subject.nativeId : '',
    });
  }

  protected readonly types = Object.entries(TYPES);
  protected readonly kubernetes = computed(() => this.domain().domain === KUBERNETES_DOMAIN);
  protected readonly directory = computed(() => this.domain().domain === DIRECTORY_DOMAIN);
  /** The only source, if there is one; a choice between several is the administrator's. */
  protected readonly source = linkedSignal<readonly string[], string>({
    source: () => this.domain().sources,
    computation: (sources, previous) =>
      previous && sources.includes(previous.value) ? previous.value : sources.length === 1 ? sources[0] : '',
  });
  protected readonly type = signal('');
  protected readonly text = signal<Readonly<Record<Field, string>>>(EMPTY);
  /** Of what is sent: a field of another domain keeps its text and says nothing. */
  protected readonly spaced = computed(() => {
    const t = this.text();
    const sent = this.kubernetes() ? [t.namespace, t.name] : this.directory() ? [t.account] : this.asks() === 'reach' ? [t.role, t.within] : [t.role];
    return sent.some((v) => v !== v.trim());
  });

  protected value(event: Event): string {
    return (event.target as HTMLInputElement | HTMLSelectElement).value;
  }

  protected set(field: Field, event: Event): void {
    const value = this.value(event);
    this.text.update((t) => ({ ...t, [field]: value }));
  }

  protected submit(event: Event): void {
    event.preventDefault(); // a native submission would put the page through a navigation
    if (this.busy()) {
      return;
    }
    const { role, within, account, namespace, name } = this.text();
    const about = { domain: this.domain().domain, source: this.source() };
    if (this.asks() === 'steps') {
      this.ask.emit({
        format: 'access-steps-question/1', ...about,
        subject: this.kubernetes() ? { kind: 'user', name: accountName(namespace, name) } : { kind: 'role', nativeId: role },
      });
    } else if (this.directory()) {
      this.ask.emit({ format: 'access-reach-question/1', ...about, subject: { kind: 'account', type: this.type(), nativeId: account }, within: null });
    } else if (about.domain === POSTGRESQL_DOMAIN) {
      this.ask.emit({ format: 'access-reach-question/1', ...about, subject: { kind: 'role', nativeId: role }, within: within === '' ? null : within });
    }
  }
}
