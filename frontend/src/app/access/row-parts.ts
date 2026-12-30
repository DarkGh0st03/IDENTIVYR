import { afterNextRender, ChangeDetectionStrategy, Component, computed, inject, Injector, input, linkedSignal, Signal, WritableSignal } from '@angular/core';

/** How many rows of a long list are written at a time. An answer can name 25,000 subjects: writing them all stops the browser for seconds. */
export const ROWS_AT_A_TIME = 200;

/** The rows of a list that are written. All of them are in memory, and each can be reached: by going on, or by its identifier. */
export class RowParts<T> {
  /** What the identifier must contain. Empty again for another list. */
  readonly wanted: WritableSignal<string>;
  readonly matching: Signal<readonly T[]>;
  readonly shown: Signal<readonly T[]>;
  private readonly limit: WritableSignal<number>;

  constructor(readonly rows: Signal<readonly T[]>, identifier: (row: T) => string) {
    this.wanted = linkedSignal({ source: rows, computation: () => '' });
    this.matching = computed(() => {
      const wanted = this.wanted().trim().toLowerCase();
      return wanted === '' ? rows() : rows().filter((row) => identifier(row).toLowerCase().includes(wanted));
    });
    this.limit = linkedSignal({ source: this.matching, computation: () => ROWS_AT_A_TIME });
    this.shown = computed(() => this.matching().slice(0, this.limit()));
  }

  more(): void {
    this.limit.update((n) => n + ROWS_AT_A_TIME);
  }
}

/** Above a long list: how much of it is written, and a search in all of it, because that of the browser sees only what is written. */
@Component({
  selector: 'idv-part-head',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let p = parts();
    @if (p.rows().length > most) {
      <div class="filters">
        <label>
          Identifier contains
          <input [attr.aria-label]="'Identifier contains, in the list ' + name()" type="text" autocomplete="off" spellcheck="false" [value]="p.wanted()" (input)="search($event)" data-testid="part-search" />
        </label>
      </div>
      <p class="hint" role="status" data-testid="part-shown">{{ shown() }}</p>
    }
  `,
})
export class PartHead {
  readonly parts = input.required<RowParts<unknown>>();
  /** The heading of the list: what is not in it can be in another. */
  readonly name = input.required<string>();
  protected readonly most = ROWS_AT_A_TIME;

  protected readonly shown = computed(() => {
    const p = this.parts();
    const [all, matching, shown] = [p.rows().length, p.matching().length, p.shown().length];
    const others = 'The others are in this answer too: search, or show more.';
    if (p.wanted().trim() === '') {
      return shown < all ? `Shown: the first ${shown} of ${all}. ${others}` : `Shown: all ${all}.`;
    }
    if (matching === 0) {
      return (
        `No identifier in the list "${this.name()}" contains this. That does not say that the subject is without the access: it can be in another ` +
        'list of this answer, among the denied, who are only counted, or not known to the core.'
      );
    }
    return shown < matching ? `Shown: the first ${shown} of the ${matching} that match, out of ${all}. ${others}` : `Shown: the ${matching} that ${matching === 1 ? 'matches' : 'match'}, out of ${all}.`;
  });

  protected search(event: Event): void {
    this.parts().wanted.set((event.target as HTMLInputElement).value);
  }
}

/** Below a long list: the next rows. The focus goes to the first of them, or whoever uses a keyboard would be past them. */
@Component({
  selector: 'idv-part-more',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (left() > 0) {
      <button type="button" (click)="more()" data-testid="part-more">Show {{ left() < most ? left() : most }} more</button>
    }
  `,
})
export class PartMore {
  readonly parts = input.required<RowParts<unknown>>();
  readonly list = input.required<HTMLElement>();
  protected readonly most = ROWS_AT_A_TIME;
  protected readonly left = computed(() => this.parts().matching().length - this.parts().shown().length);
  private readonly injector = inject(Injector);

  protected more(): void {
    const first = this.parts().shown().length;
    this.parts().more();
    afterNextRender(
      () => {
        const row = this.list().children[first] as HTMLElement | undefined;
        row?.setAttribute('tabindex', '-1');
        row?.focus();
      },
      { injector: this.injector },
    );
  }
}
