import { WritableSignal, linkedSignal } from '@angular/core';

/** Where a page of a list begins: the cursor, how many entries came before it, and what every page has to say as the first did. */
export interface Place {
  readonly cursor: string | null;
  readonly before: number;
  readonly same: string | null;
}

export const FIRST: Place = { cursor: null, before: 0, same: null };
export const PAGE_SIZE = 50;

/**
 * The place of the page that is shown. It goes on, or back to the first: each page costs the core a reading. It is not in the
 * address, because a cursor expires. `about` is what the list is of: another one starts from the first page.
 */
export class ListPlace {
  private readonly place: WritableSignal<Place>;

  constructor(about: () => unknown) {
    this.place = linkedSignal<unknown, Place>({ source: about, computation: () => FIRST });
  }

  readonly now = () => this.place();
  readonly later = () => this.place().cursor !== null;

  following(cursor: string, shown: number, same: string): void {
    this.place.update((p) => ({ cursor, before: p.before + shown, same }));
  }

  restart(): void {
    this.place.set(FIRST);
  }
}

/** Whether a page ends where its cursor says: only the last page is short, and it reaches the number of entries that match. */
export function endsWhereItSays(place: Place, shown: number, matching: number, next: unknown): boolean {
  const reached = place.before + shown;
  return next === null ? reached === matching : typeof next === 'string' && next !== '' && next !== place.cursor && shown === PAGE_SIZE && reached < matching;
}
