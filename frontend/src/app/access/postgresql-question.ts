import { ChangeDetectionStrategy, Component, ElementRef, computed, input, linkedSignal, output, signal, viewChild } from '@angular/core';
import { AccessDomain, AccessQuestion, InverseAccessQuestion } from './access.models';
import type { PrivilegeQuestion } from './lists-prepare';

export const POSTGRESQL_DOMAIN = 'postgresql-privileges';

/** How the core names an object of each type (ADR-056 §2). A type that is not here is offered without a hint. */
const OBJECTS: Readonly<Record<string, { label: string; form: string; example: string }>> = {
  'pg.role': { label: 'Role', form: 'the OID of the role', example: '16391' },
  'pg.database': { label: 'Database', form: 'the OID of the database', example: '16384' },
  'pg.schema': { label: 'Schema', form: 'database:<database>/<database OID>.<schema OID>', example: 'database:app/16384.16400' },
  'pg.relation': {
    label: 'Table, view or sequence',
    form: 'schema:<database>.<schema>/<database OID>.<relation OID>',
    example: 'schema:app.sales/16384.17000',
  },
  'pg.column': {
    label: 'Column',
    form: 'schema:<database>.<schema>/<database OID>.<relation OID>/<column number>',
    example: 'schema:app.sales/16384.17000/2',
  },
};

/**
 * The form of a forward PostgreSQL question (ADR-049, ADR-056 §2): one privilege of one role on one object, both by
 * native identifier. Sources, object types and privileges are those the API declares. As in the Kubernetes form, text is
 * sent exactly as written and checked by the core, and the browser neither keeps it nor puts it in an address.
 */
@Component({
  selector: 'idv-postgresql-question',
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
          <label for="access-role">
            Role OID
            <input id="access-role" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="access-role-hint" data-testid="role" [value]="role()" (input)="role.set(value($event))" />
          </label>
        }
      </div>
      @if (!inverse()) {
        <p class="hint" id="access-role-hint">
          The number that identifies the role, not its name. The Principals page shows it as the native identifier of the role.
        </p>
      }
      <div class="filters">
        <label for="access-type">
          Object type
          <select id="access-type" required data-testid="object-type" (change)="type.set(value($event))">
            <option value="" [selected]="type() === ''">Choose a type</option>
            @for (t of types(); track t) {
              <option [value]="t" [selected]="t === type()">{{ label(t) }}</option>
            }
          </select>
        </label>
        <label for="access-privilege">
          Privilege
          <select id="access-privilege" required data-testid="privilege" aria-describedby="access-privilege-hint" (change)="privilege.set(value($event))">
            <option value="" [selected]="privilege() === ''">Choose a privilege</option>
            @for (p of privileges(); track p) {
              <option [value]="p" [selected]="p === privilege()">{{ p }}</option>
            }
          </select>
        </label>
        <label for="access-object">
          Object identifier
          <input id="access-object" class="wide" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="access-object-hint" data-testid="object-id" [value]="object()" (input)="object.set(value($event))" />
        </label>
      </div>
      <p class="hint" id="access-privilege-hint">
        @if (type() === '') {
          The privileges depend on the object type.
        } @else {
          One privilege on one object. Being able to connect, to use the schema and to read rows are separate questions.
        }
      </p>
      <p class="hint" id="access-object-hint" data-testid="object-hint">
        @if (form(); as f) {
          Write {{ f.form }}, such as <code>{{ f.example }}</code>.
        } @else {
          The native identifier of the object.
        }
      </p>
      @if (spaced()) {
        <p class="notice" role="status" data-testid="spaces">A value begins or ends with a space. It is sent as written.</p>
      }
      <button #askButton type="submit" data-testid="ask" [attr.aria-disabled]="busy() ? 'true' : null">Ask</button>
    </form>
  `,
})
export class PostgresqlQuestion {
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
  fill({ source, role, type, privilege, object }: PrivilegeQuestion): void {
    this.source.set(source);
    this.role.set(role);
    this.type.set(type);
    this.privilege.set(privilege);
    this.object.set(object);
  }

  /** The only source, if there is one; a choice between several is the administrator's. */
  protected readonly source = linkedSignal<readonly string[], string>({
    source: () => this.domain().sources,
    computation: (sources, previous) =>
      previous && sources.includes(previous.value) ? previous.value : sources.length === 1 ? sources[0] : '',
  });
  protected readonly role = signal('');
  protected readonly object = signal('');
  protected readonly type = signal('');
  protected readonly types = computed(() => Object.keys(this.domain().actions).filter((t) => Array.isArray(this.domain().actions[t])));
  protected readonly privileges = computed(() => {
    const declared = this.types().includes(this.type()) ? this.domain().actions[this.type()] : [];
    return Array.isArray(declared) ? declared : [];
  });
  /** The privilege chosen; dropped when the other type of object does not have it. */
  protected readonly privilege = linkedSignal<readonly string[], string>({
    source: () => this.privileges(),
    computation: (privileges, previous) => (previous && privileges.includes(previous.value) ? previous.value : ''),
  });
  protected readonly form = computed(() => (Object.hasOwn(OBJECTS, this.type()) ? OBJECTS[this.type()] : null));
  protected readonly spaced = computed(() => [this.inverse() ? '' : this.role(), this.object()].some((v) => v !== v.trim()));

  protected label(type: string): string {
    return Object.hasOwn(OBJECTS, type) ? `${OBJECTS[type].label} (${type})` : type;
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
      request: { privilege: this.privilege(), type: this.type(), nativeId: this.object() },
    };
    this.ask.emit(
      this.inverse()
        ? { format: 'inverse-access-question/1', ...asked }
        : { format: 'access-question/1', ...asked, subject: { kind: 'role', nativeId: this.role() }, hypotheses: {} }, // the domain has none
    );
  }
}
