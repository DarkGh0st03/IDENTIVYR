import { ChangeDetectionStrategy, Component, ElementRef, computed, input, linkedSignal, output, signal, viewChild } from '@angular/core';
import { AccessDomain, AccessQuestion } from './access.models';
import { ROWS_DOMAIN, ROWS_FORMAT, commandText, loginText } from './rows-text';

/** The only kind of object the question has: in PostgreSQL, tables and views are relations. */
const RELATION = 'pg.relation';

/** Whether the core offers the question in the form this console knows. */
export function offersRows(domain: AccessDomain): boolean {
  return domain.domain === ROWS_DOMAIN && domain.evaluationFormat === ROWS_FORMAT && domain.hypotheses.includes('login') && Array.isArray(domain.actions[RELATION]);
}

/**
 * The form of a question about rows (M2-7, FR-046): can this role, logged in as itself, read, insert, update or delete the rows of this
 * relation? It is not the question about one privilege, and says so. What the question supposes about the login is part of
 * it: nothing is supposed unless somebody chooses it.
 */
@Component({
  selector: 'idv-rows-question',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form class="question-form" autocomplete="off" data-testid="question-form" (submit)="submit($event)" (input)="edited.emit()" (change)="edited.emit()">
      <p class="hint" data-testid="rows-hint">
        Asks whether a role that logs in as itself can work on the rows of one table or view. It takes three privileges, row security and the login
        together. A question about one single privilege is in the domain postgresql-privileges.
      </p>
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
        <label for="access-role">
          Role OID
          <input id="access-role" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="access-role-hint" data-testid="role" [value]="role()" (input)="role.set(value($event))" />
        </label>
        <label for="access-command">
          What the role would do
          <select id="access-command" required data-testid="command" (change)="command.set(value($event))">
            <option value="" [selected]="command() === ''">Choose</option>
            @for (c of commands(); track c) {
              <option [value]="c" [selected]="c === command()">{{ label(c) }}</option>
            }
          </select>
        </label>
        <label for="access-object">
          Table or view identifier
          <input id="access-object" class="wide" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="access-object-hint" data-testid="object-id" [value]="object()" (input)="object.set(value($event))" />
        </label>
      </div>
      <p class="hint" id="access-role-hint">
        The number that identifies the role, not its name. The Principals page shows it as the native identifier of the role.
      </p>
      <p class="hint" id="access-object-hint">
        Write schema:&lt;database&gt;.&lt;schema&gt;/&lt;database OID&gt;.&lt;relation OID&gt;, such as <code>schema:app.sales/16384.17000</code>.
      </p>
      <fieldset aria-describedby="access-login-hint">
        <legend>What to suppose about the login</legend>
        <label class="choice"><input type="radio" name="access-login" value="" [checked]="login() === null" (change)="login.set(null)" data-testid="login-none" /> Nothing</label>
        @for (l of logins(); track l) {
          <label class="choice"><input type="radio" name="access-login" [value]="l" [checked]="login() === l" (change)="login.set(l)" [attr.data-testid]="'login-' + l" /> {{ loginLabel(l) }}</label>
        }
        <p class="hint" id="access-login-hint">
          Nobody observes whether the server admits a login. If nothing is supposed, the answer is never Confirmed.
        </p>
      </fieldset>
      @if (spaced()) {
        <p class="notice" role="status" data-testid="spaces">A value begins or ends with a space. It is sent as written.</p>
      }
      <button #askButton type="submit" data-testid="ask" [attr.aria-disabled]="busy() ? 'true' : null">Ask</button>
    </form>
  `,
})
export class RowsQuestion {
  readonly domain = input.required<AccessDomain>();
  /** An evaluation is running: a new question waits for its end or its cancellation. */
  readonly busy = input(false);
  readonly ask = output<AccessQuestion>();
  readonly edited = output<void>();

  private readonly askButton = viewChild.required<ElementRef<HTMLButtonElement>>('askButton');

  /** For the page: where the keyboard goes when the control that had the focus disappears. */
  focusAsk(): void {
    this.askButton().nativeElement.focus();
  }

  /** The only source, if there is one; a choice between several is the administrator's. */
  protected readonly source = linkedSignal<readonly string[], string>({
    source: () => this.domain().sources,
    computation: (sources, previous) =>
      previous && sources.includes(previous.value) ? previous.value : sources.length === 1 ? sources[0] : '',
  });
  protected readonly role = signal('');
  protected readonly object = signal('');
  protected readonly command = signal('');
  protected readonly login = signal<string | null>(null);
  protected readonly commands = computed(() => this.domain().actions[RELATION] as string[]);
  /** A value the console has no words for is not offered: nobody would know what is supposed. */
  protected readonly logins = computed(() => (this.domain().hypothesisValues?.['login'] ?? []).filter((l) => loginText(l) !== null));
  protected readonly spaced = computed(() => [this.role(), this.object()].some((v) => v !== v.trim()));

  protected label(command: string): string {
    const text = commandText(command);
    return text === null ? command : `${text.label} (${command})`;
  }

  protected loginLabel(login: string): string {
    return loginText(login)!.choice;
  }

  protected value(event: Event): string {
    return (event.target as HTMLInputElement | HTMLSelectElement).value;
  }

  protected submit(event: Event): void {
    event.preventDefault(); // a native submission would put the page through a navigation
    if (this.busy()) {
      return;
    }
    this.ask.emit({
      format: 'access-question/1',
      domain: ROWS_DOMAIN,
      source: this.source(),
      subject: { kind: 'role', nativeId: this.role() },
      request: { command: this.command(), type: RELATION, nativeId: this.object() },
      hypotheses: { login: this.login() },
    });
  }
}
