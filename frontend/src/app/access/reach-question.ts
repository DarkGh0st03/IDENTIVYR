import { ChangeDetectionStrategy, Component, ElementRef, computed, input, linkedSignal, output, signal, viewChild } from '@angular/core';
import { AccessDomain, ReachQuestion } from './access.models';
import type { IdentityQuestion } from './lists-prepare';

type Field = 'namespace' | 'name' | 'within';

/**
 * The form of "what does this service account reach?" (FR-049, ADR-056 §12). The console writes the user name from the namespace and the
 * name, because the core answers for no other kind of user. As in the other forms, the browser keeps nothing of what is typed.
 */
@Component({
  selector: 'idv-reach-question',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form class="question-form" autocomplete="off" data-testid="question-form" (submit)="submit($event)" (input)="edited.emit()" (change)="edited.emit()">
      <ul class="hint" data-testid="reach-scope">
        <li>Only for Kubernetes service accounts. The groups of another user are not observed, so what its list lacks could not be told.</li>
        <li>Only direct access: what the account could give itself with one more step is not in the list.</li>
        <li>Only the last reading of the source.</li>
      </ul>
      <div class="filters">
        <label for="reach-source">
          Source
          <select id="reach-source" required data-testid="source" (change)="source.set(value($event))">
            <option value="" [selected]="source() === ''">Choose a source</option>
            @for (s of domain().sources; track s) {
              <option [value]="s" [selected]="s === source()">{{ s }}</option>
            }
          </select>
        </label>
        <label for="reach-namespace">
          Namespace of the service account
          <input id="reach-namespace" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" data-testid="account-namespace" [value]="text().namespace" (input)="set('namespace', $event)" />
        </label>
        <label for="reach-name">
          Name of the service account
          <input id="reach-name" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" data-testid="account-name" [value]="text().name" (input)="set('name', $event)" />
        </label>
        <label for="reach-within">
          Look within one namespace (empty: every one that is read)
          <input id="reach-within" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="reach-within-hint" data-testid="within" [value]="text().within" (input)="set('within', $event)" />
        </label>
      </div>
      <p class="hint" id="reach-within-hint">
        This is where the rules hold, not where the account is. The bindings of the whole cluster are always included. Only within one namespace can
        the core say that the list is complete.
      </p>
      @if (spaced()) {
        <p class="notice" role="status" data-testid="spaces">A value begins or ends with a space. It is sent as written, and names another object.</p>
      }
      <button #askButton type="submit" data-testid="ask" [attr.aria-disabled]="busy() ? 'true' : null">Ask</button>
    </form>
  `,
})
export class ReachQuestionForm {
  readonly domain = input.required<AccessDomain>();
  /** An evaluation is running: a new question waits for its end or its cancellation. */
  readonly busy = input(false);
  readonly ask = output<ReachQuestion>();
  readonly edited = output<void>();

  private readonly askButton = viewChild.required<ElementRef<HTMLButtonElement>>('askButton');

  /** For the page: where the keyboard goes when the control that had the focus disappears. */
  focusAsk(): void {
    this.askButton().nativeElement.focus();
  }

  /** Holds this account and nothing that was there before. */
  fill({ source, subject }: IdentityQuestion): void {
    const [namespace, name] = subject.kind === 'user' ? subject.name.split(':').slice(2) : ['', ''];
    this.source.set(source);
    this.text.set({ namespace, name, within: '' });
  }

  /** The only source, if there is one; a choice between several is the administrator's. */
  protected readonly source = linkedSignal<readonly string[], string>({
    source: () => this.domain().sources,
    computation: (sources, previous) =>
      previous && sources.includes(previous.value) ? previous.value : sources.length === 1 ? sources[0] : '',
  });
  protected readonly text = signal<Readonly<Record<Field, string>>>({ namespace: '', name: '', within: '' });
  protected readonly spaced = computed(() => Object.values(this.text()).some((v) => v !== v.trim()));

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
    const { namespace, name, within } = this.text();
    this.ask.emit({
      format: 'access-reach-question/1',
      domain: this.domain().domain,
      source: this.source(),
      subject: { kind: 'user', name: `system:serviceaccount:${namespace}:${name}` },
      within: within === '' ? null : within,
    });
  }
}
