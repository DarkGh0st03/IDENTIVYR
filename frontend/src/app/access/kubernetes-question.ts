import { ChangeDetectionStrategy, Component, ElementRef, computed, input, linkedSignal, output, signal, viewChild } from '@angular/core';
import { AccessDomain, AccessQuestion, InverseAccessQuestion } from './access.models';
import { KubernetesPermissionQuestion } from './reach-permissions';

export const KUBERNETES_DOMAIN = 'kubernetes-rbac';

type RequestKind = 'resource' | 'url';
type Field = 'user' | 'otherVerb' | 'apiGroup' | 'resource' | 'subresource' | 'namespace' | 'name' | 'url' | 'groups';

const EMPTY: Readonly<Record<Field, string>> = {
  user: '', otherVerb: '', apiGroup: '', resource: '', subresource: '', namespace: '', name: '', url: '', groups: '',
};
const OTHER = 'other verb'; // a space: never a declared verb

/**
 * The form of a forward Kubernetes question (ADR-048, ADR-056 §2). Sources, verbs and hypotheses are those the API
 * declares. Text is sent exactly as written and checked by the core. The fields have no name and no autocompletion, so
 * the browser neither keeps what was typed nor puts it in an address.
 */
@Component({
  selector: 'idv-kubernetes-question',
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
          <label for="access-user">
            User name
            <input id="access-user" class="wide" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="access-user-hint" data-testid="user" [value]="text().user" (input)="set('user', $event)" />
          </label>
        }
      </div>
      @if (!inverse()) {
        <p class="hint" id="access-user-hint">
          The name as the API server sees it. A service account is <code>system:serviceaccount:&lt;namespace&gt;:&lt;name&gt;</code>.
        </p>
      }
      <fieldset>
        <legend>Request for</legend>
        <label class="choice"><input type="radio" value="resource" [checked]="kind() === 'resource'" (change)="kind.set('resource')" data-testid="kind-resource" /> a resource</label>
        <label class="choice"><input type="radio" value="url" [checked]="kind() === 'url'" (change)="kind.set('url')" data-testid="kind-url" /> a URL that is not a resource</label>
      </fieldset>
      <div class="filters">
        <label for="access-verb">
          Verb
          <select id="access-verb" required data-testid="verb" (change)="verb.set(value($event))">
            <option value="" [selected]="verb() === ''">Choose a verb</option>
            @for (v of verbs(); track v) {
              <option [value]="v" [selected]="v === verb()">{{ v }}</option>
            }
            @if (domain().actions['others']) {
              <option [value]="other" [selected]="verb() === other">Another verb…</option>
            }
          </select>
        </label>
        @if (verb() === other) {
          <label for="access-other-verb">
            Other verb, such as bind
            <input id="access-other-verb" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" data-testid="other-verb" [value]="text().otherVerb" (input)="set('otherVerb', $event)" />
          </label>
        }
        @if (kind() === 'resource') {
          <label for="access-group">
            API group (empty: core group)
            <input id="access-group" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" data-testid="api-group" [value]="text().apiGroup" (input)="set('apiGroup', $event)" />
          </label>
          <label for="access-resource">
            Resource, such as pods
            <input id="access-resource" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" data-testid="resource" [value]="text().resource" (input)="set('resource', $event)" />
          </label>
          <label for="access-subresource">
            Subresource (optional)
            <input id="access-subresource" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" data-testid="subresource" [value]="text().subresource" (input)="set('subresource', $event)" />
          </label>
          <label for="access-namespace">
            Namespace (empty: whole cluster)
            <input id="access-namespace" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" data-testid="namespace" [value]="text().namespace" (input)="set('namespace', $event)" />
          </label>
          <label for="access-name">
            Object name (empty: any object)
            <input id="access-name" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" data-testid="object-name" [value]="text().name" (input)="set('name', $event)" />
          </label>
        } @else {
          <label for="access-url">
            URL path, such as /metrics
            <input id="access-url" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" data-testid="url" [value]="text().url" (input)="set('url', $event)" />
          </label>
        }
      </div>
      @if (!inverse() && domain().hypotheses.includes('declaredGroups')) {
        <fieldset>
          <legend>Hypothesis</legend>
          <label class="choice"><input type="checkbox" [checked]="supposing()" (change)="supposing.set(!supposing())" data-testid="suppose-groups" /> Suppose which groups the user is in</label>
          @if (supposing()) {
            <label for="access-groups" class="stacked">
              Groups, one on each line
              <textarea id="access-groups" rows="4" autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="access-groups-hint" data-testid="groups" [value]="text().groups" (input)="set('groups', $event)"></textarea>
            </label>
            <p class="hint" id="access-groups-hint">
              These are supposed to be all the groups, besides those that follow from the name. No line means "in no other group".
              An answer that uses them is about the hypothesis, not about the user as observed.
            </p>
          }
        </fieldset>
      }
      @if (spaced()) {
        <p class="notice" role="status" data-testid="spaces">A value begins or ends with a space. It is sent as written, and names another object.</p>
      }
      <button #askButton type="submit" data-testid="ask" [attr.aria-disabled]="busy() ? 'true' : null">Ask</button>
    </form>
  `,
})
export class KubernetesQuestion {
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

  /** Holds this question and nothing that was there before: what is left in a field, or supposed, would make it another one. */
  fill(question: KubernetesPermissionQuestion): void {
    const { verb, apiGroup, resource, subresource, namespace, name, url } = question.permission;
    this.source.set(question.source);
    this.kind.set(url === null ? 'resource' : 'url');
    const known = this.verbs().includes(verb);
    this.verb.set(known ? verb : OTHER);
    this.supposing.set(false);
    this.text.set({
      ...EMPTY, user: question.user, otherVerb: known ? '' : verb, apiGroup: apiGroup ?? '', resource: resource ?? '', subresource: subresource ?? '',
      namespace: namespace ?? '', name: name ?? '', url: url ?? '',
    });
  }

  protected readonly other = OTHER;
  /** The only source, if there is one; a choice between several is the administrator's. */
  protected readonly source = linkedSignal<readonly string[], string>({
    source: () => this.domain().sources,
    computation: (sources, previous) =>
      previous && sources.includes(previous.value) ? previous.value : sources.length === 1 ? sources[0] : '',
  });
  protected readonly kind = signal<RequestKind>('resource');
  protected readonly verbs = computed(() => {
    const declared = this.domain().actions[this.kind()];
    return Array.isArray(declared) ? declared : [];
  });
  /** The verb chosen; dropped when the other kind of request does not have it. */
  protected readonly verb = linkedSignal<readonly string[], string>({
    source: () => this.verbs(),
    computation: (verbs, previous) =>
      previous && (previous.value === OTHER || verbs.includes(previous.value)) ? previous.value : '',
  });
  protected readonly text = signal<Readonly<Record<Field, string>>>(EMPTY);
  protected readonly supposing = signal(false);
  private readonly groups = computed(() => this.text().groups.split('\n').filter((line) => line !== ''));
  protected readonly spaced = computed(() => {
    const t = this.text();
    const sent = this.kind() === 'url' ? [t.url] : [t.apiGroup, t.resource, t.subresource, t.namespace, t.name];
    if (!this.inverse()) {
      sent.push(t.user);
    }
    if (this.verb() === OTHER) {
      sent.push(t.otherVerb);
    }
    if (!this.inverse() && this.supposing()) {
      sent.push(...this.groups());
    }
    return sent.some((v) => v !== v.trim());
  });

  protected value(event: Event): string {
    return (event.target as HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement).value;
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
    const t = this.text();
    const resource = this.kind() === 'resource';
    const optional = (value: string) => (resource && value !== '' ? value : null);
    const asked = {
      domain: this.domain().domain,
      source: this.source(),
      request: {
        verb: this.verb() === OTHER ? t.otherVerb : this.verb(),
        apiGroup: resource ? t.apiGroup : null, // the core group is the empty name, and has to be written
        resource: optional(t.resource),
        subresource: optional(t.subresource),
        namespace: optional(t.namespace),
        name: optional(t.name),
        url: resource ? null : t.url,
      },
    };
    this.ask.emit(
      this.inverse()
        ? { format: 'inverse-access-question/1', ...asked }
        : {
            format: 'access-question/1',
            ...asked,
            subject: { kind: 'user', name: t.user },
            // Not declared and "in no other group" are two different questions.
            hypotheses: { declaredGroups: this.supposing() ? this.groups() : null },
          },
    );
  }
}
