import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { DestroyRef, Injectable, computed, effect, inject, signal, untracked } from '@angular/core';
import { Subscription } from 'rxjs';
import { ApiAccess } from '../auth/api-access';
import { AuthService } from '../auth/auth.service';
import { classifyError, identityRequest, principalRequest, PROBLEM_TEXT } from '../identity/identity-api';
import { IdentityDetailDocument, PrincipalDetailDocument, PrincipalRef } from '../identity/identity.models';
import { PAGE, isIdentityAnswer, isNeighboursDocument, isPrincipalAnswer, neighboursRequest, objectKey, ownerKey, stepKey } from './graph-api';
import { NeighboursDocument, Step } from './graph.models';
import { Answers, Numbers, Reading, buildView, freePlaces, isNeighbours } from './graph-view';

type StepReading = Reading<NeighboursDocument | IdentityDetailDocument>;
const EMPTY: Answers = { steps: new Map(), associated: new Map() };

/**
 * The readings that make the view, one at a time and in the order of the steps: each asks only for what still fits. What a
 * step has brought is kept while the step stays; after a failure that may pass, the later ones wait for a manual retry.
 */
@Injectable()
export class GraphStore {
  private readonly http = inject(HttpClient);
  private readonly access = inject(ApiAccess);
  private readonly answers = signal<Answers>(EMPTY);
  private readonly steps = signal<readonly Step[]>([]);
  private numbers = new Numbers();
  private places = new Map<string, { cursor: string | null; before: number }>();
  private active: { key: string; request: Subscription } | null = null;

  readonly refusal = this.access.refusal;
  /** A reading failed, and those after it were not asked for. */
  readonly halted = signal(false);
  readonly view = computed(() => buildView(this.steps(), this.answers(), this.numbers));
  readonly busy = computed(() => {
    const states = [...this.steps().map((s) => this.answers().steps.get(stepKey(s))), ...this.answers().associated.values()];
    return !this.halted() && this.refusal() === null && states.some((r) => r === undefined || r.state === 'waiting' || r.state === 'loading');
  });

  constructor() {
    const auth = inject(AuthService);
    // Neither the list nor the drawing outlives the session, or a refusal of it.
    effect(() => {
      if (this.refusal() !== null || !auth.signedIn()) {
        untracked(() => this.forget());
      }
    });
    inject(DestroyRef).onDestroy(() => this.stop());
  }

  /** The steps of the address. Another start is another view, with numbers of its own. */
  show(steps: readonly Step[]): void {
    const before = this.steps();
    if (steps.length === 0 || before.length === 0 || stepKey(steps[0]) !== stepKey(before[0])) {
      this.forget();
      this.numbers = new Numbers();
    }
    const kept = new Set(steps.map(stepKey));
    const owners = new Set(steps.map(ownerKey));
    if (this.active !== null && !kept.has(this.active.key) && !owners.has(this.active.key)) {
      this.stop();
    }
    for (const key of this.places.keys()) {
      if (!kept.has(key)) {
        this.places.delete(key);
      }
    }
    this.steps.set(steps);
    this.answers.update((a) => ({
      // What did not fit is asked for again: something else may have been closed.
      steps: new Map([...a.steps].filter(([key, r]) => kept.has(key) && r.state !== 'no-room' && r.state !== 'skipped')),
      associated: new Map([...a.associated].filter(([key]) => owners.has(key))),
    }));
    this.halted.set(false);
    this.next();
  }

  /** Every reading again, from the first pages. The numbers stay. */
  again(): void {
    const looked = [...this.answers().associated.keys()];
    this.access.clear();
    this.forget();
    this.answers.set({ steps: new Map(), associated: new Map(looked.map((key) => [key, { state: 'waiting' }])) });
    this.next();
  }

  retry(): void {
    if (this.refusal() !== null) {
      this.again();
      return;
    }
    const passed = <T>(readings: ReadonlyMap<string, Reading<T>>) => [...readings].filter(([, r]) => r.state !== 'failed' && r.state !== 'inconsistent');
    const { steps, associated } = this.answers();
    const looked = [...associated].map(([key, r]): [string, Reading<PrincipalDetailDocument>] => [key, r.state === 'failed' || r.state === 'inconsistent' ? { state: 'waiting' } : r]);
    this.answers.set({ steps: new Map(passed(steps).filter(([, r]) => r.state !== 'skipped')), associated: new Map(looked) });
    this.halted.set(false);
    this.next();
  }

  /** The next page of a reading in place of this one, or its first. */
  turn(step: Step, to: 'next' | 'first'): void {
    const key = stepKey(step);
    const now = this.answers().steps.get(key);
    if (now?.state !== 'ready' || !isNeighbours(now.answer)) {
      return;
    }
    const { next, before, returned } = now.answer;
    this.places.set(key, to === 'next' && next !== null ? { cursor: next, before: before + returned } : { cursor: null, before: 0 });
    this.put(key, { state: 'waiting' });
    this.next();
  }

  /** The identity of a principal: a whole correlation, so only when it is asked for. */
  lookFor(ref: PrincipalRef): void {
    this.associate(objectKey(ref), { state: 'waiting' });
    this.next();
  }

  free(step: Step): number {
    const steps = this.steps();
    return freePlaces(steps.some((s) => stepKey(s) === stepKey(step)) ? steps : [...steps, step], this.answers());
  }

  private next(): void {
    if (this.active !== null || this.halted() || this.refusal() !== null) {
      return;
    }
    const { steps: readings, associated } = this.answers();
    for (const step of this.steps()) {
      const key = stepKey(step);
      if ((readings.get(key)?.state ?? 'waiting') === 'waiting') {
        this.ask(step, key);
        return;
      }
    }
    for (const step of this.steps()) {
      if (step.kind === 'object' && associated.get(ownerKey(step))?.state === 'waiting') {
        this.askIdentity(step.ref);
        return;
      }
    }
  }

  private ask(step: Step, key: string): void {
    if (step.kind === 'group' && !this.needed(step)) {
      this.put(key, { state: 'skipped' });
      this.next();
      return;
    }
    if (step.kind === 'identity') {
      this.send<IdentityDetailDocument>(key, identityRequest(step.id), (value) => isIdentityAnswer(value, step.id), (r) => this.put(key, r));
      return;
    }
    const limit = Math.min(PAGE, this.free(step));
    if (limit === 0) {
      this.put(key, { state: 'no-room' });
      this.next();
      return;
    }
    const group = step.kind === 'group' ? step.group : null;
    const { cursor, before } = this.places.get(key) ?? { cursor: null, before: 0 };
    const restarted = this.restarted.delete(key);
    this.send<NeighboursDocument>(
      key,
      neighboursRequest(step.ref, group, limit, cursor),
      (value) => isNeighboursDocument(value, step.ref, group, limit, before),
      (reading) => {
        const over = reading.state === 'failed' && reading.error instanceof HttpErrorResponse && [400, 409].includes(reading.error.status);
        if (cursor !== null && over) {
          // The source changed between two pages, or the place in the list is no longer valid: from the first page again.
          this.places.delete(key);
          this.restarted.add(key);
          this.put(key, { state: 'waiting' });
        } else {
          this.put(key, reading.state === 'ready' ? { ...reading, restarted } : reading);
        }
      },
    );
  }

  private readonly restarted = new Set<string>();

  /** A group of the address is asked for only if its object has it now, and does not list it already. */
  private needed(step: Step & { kind: 'group' }): boolean {
    const owner = this.view().sections.find((s) => s.node.key === ownerKey(step));
    return owner !== undefined && !owner.whole && owner.groups.some((g) => g.step !== null && stepKey(g.step) === stepKey(step));
  }

  private askIdentity(ref: PrincipalRef): void {
    const key = objectKey(ref);
    this.send<PrincipalDetailDocument>(key, principalRequest(ref), (value) => isPrincipalAnswer(value, ref), (r) => this.associate(key, r));
  }

  private send<T>(key: string, request: ReturnType<typeof principalRequest>, valid: (value: unknown) => value is T, put: (reading: Reading<T>) => void): void {
    put({ state: 'loading' });
    const done = (reading: Reading<T>) => {
      this.active = null;
      put(reading);
      this.next();
    };
    const sent = this.http.get<unknown>(request.url, { params: request.params }).subscribe({
      next: (value) => done(valid(value) ? { state: 'ready', answer: value } : { state: 'inconsistent' }),
      error: (error: unknown) => {
        this.halted.set(PROBLEM_TEXT[classifyError(error)].retryable && !(error instanceof HttpErrorResponse && error.status === 409));
        done({ state: 'failed', error });
      },
    });
    if (!sent.closed) {
      this.active = { key, request: sent };
    }
  }

  private put(key: string, reading: StepReading): void {
    this.answers.update((a) => ({ ...a, steps: new Map(a.steps).set(key, reading) }));
  }

  private associate(key: string, reading: Reading<PrincipalDetailDocument>): void {
    this.answers.update((a) => ({ ...a, associated: new Map(a.associated).set(key, reading) }));
  }

  private stop(): void {
    this.active?.request.unsubscribe();
    this.active = null;
  }

  private forget(): void {
    this.stop();
    this.places.clear();
    this.restarted.clear();
    this.halted.set(false);
    this.answers.set(EMPTY);
  }
}
