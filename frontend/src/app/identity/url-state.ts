/*
 * Query parameters and the debounced search field (M1.5 review, items C.1 and C.2).
 *
 * The router binds a query parameter to a component input as whatever the URL carries: undefined when it is
 * absent, a string, or an array of strings when the parameter is repeated (?q=a&q=b). Inputs therefore take
 * `unknown` and reduce it with one deterministic policy.
 */
import { DestroyRef, WritableSignal, inject, linkedSignal } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { NavigationEnd, NavigationStart, ParamMap, Router } from '@angular/router';
import { filter } from 'rxjs';

/**
 * A list filter from the URL: absent → '' (no filter); a string → itself, unchanged (spaces and Unicode are
 * matched by the filter, not altered here); a repeated parameter → its FIRST value, as ParamMap.get reads it;
 * anything else → ''. The pages say when a parameter is repeated (see repeatedParameters), so the first value
 * is never applied silently.
 */
export function queryText(value: unknown): string {
  if (typeof value === 'string') {
    return value;
  }
  if (Array.isArray(value)) {
    const first: unknown = value[0];
    return typeof first === 'string' ? first : '';
  }
  return '';
}

/**
 * A key that selects one record (identity id, principal reference part, source key): only a single string
 * counts. A repeated parameter is ambiguous: it becomes '', which no key validator accepts, so the page sends
 * no request and says the address does not carry a well-formed key. Absent stays undefined.
 */
export function queryKey(value: unknown): string | undefined {
  if (value === undefined || value === null) {
    return undefined;
  }
  return typeof value === 'string' ? value : '';
}

/** The parameters among `names` that the URL repeats, in the order given. */
export function repeatedParameters(params: ParamMap, names: readonly string[]): string[] {
  return names.filter((name) => params.getAll(name).length > 1);
}

/**
 * The search field's text and its pending, debounced application to the URL.
 *
 * Policy: the field shows what was typed; after `delayMs` without typing, the text is applied with `apply`.
 * A pending application is cancelled by ANY navigation that starts before it fires (reset, another filter,
 * paging, back or forward, a link, leaving the page) and by the component's destruction, so a superseded
 * timer can never write an old search back into the URL. At the end of every navigation the field is
 * re-synchronized with the URL, so it never shows text that is not the applied filter. A filter change made
 * on the same page carries the pending text with it (takePending), so typed text is not lost.
 */
export class DebouncedSearch {
  private readonly router = inject(Router);
  private timer: ReturnType<typeof setTimeout> | undefined;
  private readonly navigationEnd = toSignal(this.router.events.pipe(filter((e) => e instanceof NavigationEnd)));
  readonly draft: WritableSignal<string>;

  constructor(
    private readonly applied: () => string,
    private readonly apply: (value: string) => void,
    private readonly delayMs = 250,
  ) {
    this.draft = linkedSignal(() => {
      this.navigationEnd();
      return this.applied();
    });
    const starts = this.router.events
      .pipe(filter((e) => e instanceof NavigationStart))
      .subscribe(() => this.cancel());
    inject(DestroyRef).onDestroy(() => {
      this.cancel();
      starts.unsubscribe();
    });
  }

  /** The user typed `value`. */
  input(value: string): void {
    this.draft.set(value);
    this.cancel();
    this.timer = setTimeout(() => {
      this.timer = undefined;
      this.apply(value);
    }, this.delayMs);
  }

  /** The typed text not yet applied, if any, for a navigation that carries it; cancels the pending timer. */
  takePending(): string | undefined {
    if (this.timer === undefined) {
      return undefined;
    }
    this.cancel();
    return this.draft();
  }

  /** Drops any pending text and shows the applied filter again (for a reset, which may not navigate). */
  discard(value = this.applied()): void {
    this.cancel();
    this.draft.set(value);
  }

  get pending(): boolean {
    return this.timer !== undefined;
  }

  private cancel(): void {
    clearTimeout(this.timer);
    this.timer = undefined;
  }
}
