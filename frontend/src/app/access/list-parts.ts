import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from './access-text';
import { ListParts } from './lists.models';

/** When a list was made, and on what. */
@Component({
  selector: 'idv-list-time',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <p data-testid="evaluated-at">
      Evaluated at {{ show(at()) }}, on the last reading of the source. The answer does not say when that was: see <a [routerLink]="['/sources']">Sources</a>.
    </p>
  `,
})
export class ListTime {
  readonly at = input.required<string>();
  protected readonly show = visible;
}

/** What every list ends with: the limits the core states, always in sight, and where the answer comes from. */
@Component({
  selector: 'idv-list-end',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let p = parts().provenance;
    <h4>Limits stated by the core</h4>
    <ul data-testid="limits">
      @for (l of parts().limits; track $index) {
        <li>{{ show(l) }}</li>
      }
    </ul>
    <h4>Provenance</h4>
    <dl class="facts" data-testid="provenance">
      <dt>Evaluator</dt>
      <dd>{{ show(p.evaluator) }}, version {{ show(p.evaluatorVersion) }}</dd>
      @for (e of entries(p.domain); track e[0]) {
        <dt>Taken as given: {{ show(e[0]) }}</dt>
        <dd>{{ show(e[1]) }}</dd>
      }
      @for (e of entries(p.assumptions); track e[0]) {
        <dt>Assumption: {{ show(e[0]) }}</dt>
        <dd>{{ show(e[1]) }}</dd>
      }
      @for (e of entries(p.epochs); track e[0]) {
        <dt>Epoch of {{ show(e[0]) }}</dt>
        <dd class="digest">{{ show(e[1]) }}</dd>
      }
      <dt>Projection configuration</dt>
      <dd class="digest">{{ show(p.configurationDigest) }}</dd>
      <dt>Digest of the question</dt>
      <dd class="digest">{{ show(parts().digests.question) }}</dd>
    </dl>
  `,
})
export class ListEnd {
  readonly parts = input.required<ListParts>();
  protected readonly show = visible;

  protected entries(map: Record<string, string>): [string, string][] {
    return Object.entries(map);
  }
}

/** Codes of ways or things that are not in a list, each in words. One that the console does not know is shown as it is, and never left out. */
@Component({
  selector: 'idv-named-codes',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <ul class="coded">
      @for (c of codes(); track $index) {
        <li>{{ words()(c) ?? 'The console has no explanation of this code.' }} <span class="code">{{ show(c) }}</span></li>
      }
    </ul>
  `,
})
export class NamedCodes {
  readonly codes = input.required<readonly string[]>();
  readonly words = input.required<(code: string) => string | null>();
  protected readonly show = visible;
}
