import { NgTemplateOutlet } from '@angular/common';
import { ChangeDetectionStrategy, Component, ElementRef, afterNextRender, computed, effect, inject, Injector, input, signal, untracked, viewChild } from '@angular/core';
import { Router, RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { ApiError, Codes, Outcome } from '../identity/identity-ui';
import { classifyError, isIdentityId } from '../identity/identity-api';
import { queryKey } from '../identity/url-state';
import { MAX_ADDRESS, MAX_NODES, MAX_OPENINGS, PAGE, addressLength, addressOf, isGraphRef, ownerKey, stepsOf } from './graph-api';
import { GraphDrawing } from './graph-drawing';
import { GraphItems, GraphName, GraphPageLink } from './graph-items';
import { GraphStore } from './graph-store';
import { certaintyText, groupText, hasPrincipalPage, reasonText } from './graph-text';
import { GraphNode, GroupView, Section, isNeighbours } from './graph-view';
import { NeighboursDocument, ReadingReason, Step } from './graph.models';

/** The relations of one identity or object, opened one at a time (UIR-005). The list is the main view; the drawing repeats it. */
@Component({
  selector: 'idv-graph-page',
  imports: [ApiError, Codes, GraphDrawing, GraphItems, GraphName, GraphPageLink, NgTemplateOutlet, Outcome, RouterLink],
  providers: [GraphStore],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './graph.page.html',
  styleUrl: './graph.page.css',
})
export class GraphPage {
  readonly identity = input<string | undefined, unknown>(undefined, { transform: queryKey });
  readonly source = input<string | undefined, unknown>(undefined, { transform: queryKey });
  readonly type = input<string | undefined, unknown>(undefined, { transform: queryKey });
  readonly nativeId = input<string | undefined, unknown>(undefined, { transform: queryKey });
  readonly open = input<readonly unknown[], unknown>([], { transform: (value) => (value === undefined ? [] : [value].flat()) });

  protected readonly store = inject(GraphStore);
  private readonly router = inject(Router);
  private readonly injector = inject(Injector);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly heading = viewChild.required<ElementRef<HTMLElement>>('heading');

  protected readonly page = PAGE;
  protected readonly maxNodes = MAX_NODES;
  protected readonly maxOpenings = MAX_OPENINGS;
  protected readonly certainty = certaintyText;
  protected readonly group = groupText;
  protected readonly shown = visible;
  protected readonly correlated = hasPrincipalPage;

  protected readonly empty = computed(() => [this.identity(), this.source(), this.type(), this.nativeId()].every((v) => v === undefined) && this.open().length === 0);
  protected readonly steps = computed(() => {
    const [id, source, type, nativeId, open] = [this.identity(), this.source(), this.type(), this.nativeId(), this.open()];
    if (!open.every((o) => typeof o === 'string')) {
      return null;
    }
    if (id !== undefined) {
      return isIdentityId(id) && [source, type, nativeId].every((v) => v === undefined) ? stepsOf({ kind: 'identity', id }, open) : null;
    }
    const ref = { source, type, nativeId };
    return isGraphRef(ref) ? stepsOf({ kind: 'object', ref }, open) : null;
  });
  protected readonly view = this.store.view;
  /** The openings of the address that are not in the view as they are asked for, and why. */
  protected readonly notRedone = computed(() =>
    this.view().sections.flatMap((s) => {
      if (s.reading.state === 'no-room') {
        return [{ key: s.node.key, text: `${s.node.number} was not opened: the view already holds ${MAX_NODES} objects.` }];
      }
      const answer = this.neighbours(s);
      if (answer === null || s.whole) {
        return [];
      }
      const full = s.groups.filter((g) => g.reading?.state === 'no-room').map((g) => `“${groupText(g.group)}” of ${s.node.number} was not opened: the view already holds ${MAX_NODES} objects.`);
      const gone = (this.steps() ?? []).filter((step) => step.kind === 'group' && ownerKey(step) === s.node.key && !s.groups.some((g) => g.step === step));
      return [...full, ...gone.map((step) => `“${step.kind === 'group' ? groupText(step.group) : ''}” of ${s.node.number} was not opened: the object no longer has such relations.`)].map(
        (text, i) => ({ key: `${s.node.key}/${i}`, text }),
      );
    }),
  );

  /** What the last command did. The number of objects is said beside it. */
  protected readonly message = signal('');
  private before: ReadonlySet<string> = new Set();
  private working = false;
  private target: string | null = null;

  constructor() {
    let first = true;
    effect(() => {
      const steps = this.steps();
      untracked(() => {
        this.begin();
        this.store.show(steps ?? []);
        if (!first) {
          this.focusLater();
        }
        first = false;
      });
    });
    // A command has ended when nothing is being read any more.
    effect(() => {
      const busy = this.store.busy();
      const nodes = this.view().nodes;
      untracked(() => {
        if (!busy && this.working) {
          this.working = false;
          this.report(new Set(nodes.map((n) => n.key)));
        }
      });
    });
  }

  protected neighbours(s: Section): NeighboursDocument | null {
    return s.reading.state === 'ready' && isNeighbours(s.reading.answer) ? s.reading.answer : null;
  }
  protected evaluatedAt(s: Section): string {
    return s.reading.state === 'ready' ? s.reading.answer.context.evaluatedAt : '';
  }
  protected notFound(error: unknown): boolean {
    return classifyError(error) === 'not-found';
  }
  protected totals(g: GroupView): string {
    const { total, notObserved } = g.count;
    return notObserved === 0 ? `${total}` : `${total}, of which ${notObserved} not observed in the latest complete reading`;
  }
  protected notObserved(doc: NeighboursDocument): boolean {
    return doc.matching > 0 && doc.counts.every((c) => c.notObserved === c.total);
  }
  protected types(doc: NeighboursDocument, complete: boolean) {
    return doc.reading.types.filter((t) => t.complete === complete);
  }
  protected reasons(list: readonly ReadingReason[]): string {
    return list
      .map((r) => {
        const where = r.examples.length === 0 ? '' : `, for example ${r.examples.map(visible).join(', ')}`;
        const detail = r.detail === null ? '' : ` ${reasonText(r.detail)}`;
        return `${reasonText(r.code)}${detail} [${r.partitions} ${r.partitions === 1 ? 'part' : 'parts'} of the source${where}]`;
      })
      .join('; ');
  }
  protected readonly reasonOf = reasonText;
  protected range(doc: NeighboursDocument): string {
    return doc.returned === 0 ? `None of ${doc.matching} shown` : `Shown ${doc.before + 1} to ${doc.before + doc.returned} of ${doc.matching}`;
  }

  /* Commands. */

  protected openNode(node: GraphNode): void {
    this.add(node.ref === null ? { kind: 'identity', id: node.identityId! } : { kind: 'object', ref: node.ref }, `section:${node.key}`);
  }
  protected openIdentity(id: string): void {
    this.add({ kind: 'identity', id }, `section:~identity/${id}`);
  }
  protected openGroup(s: Section, g: GroupView): void {
    if (s.step.kind === 'object') {
      this.add({ kind: 'group', ref: s.step.ref, group: g.group }, `group:${s.node.key}:${g.key}`);
    }
  }
  protected closeGroup(s: Section, g: GroupView): void {
    this.go(this.steps()!.filter((step) => step !== g.step), `open-group:${s.node.key}:${g.key}`);
  }
  protected close(s: Section): void {
    // Its groups go with it. What was opened from it stays.
    this.go(this.steps()!.filter((step) => ownerKey(step) !== s.node.key), `item:${s.node.key}`);
  }
  protected startFrom(s: Section): void {
    void this.router.navigate(['/graph'], { queryParams: addressOf([s.step]) });
    this.target = 'title';
  }
  protected turn(step: Step, to: 'next' | 'first', focus: string): void {
    this.begin();
    this.store.turn(step, to);
    this.focus(focus);
  }
  protected lookFor(s: Section): void {
    if (s.step.kind === 'object') {
      this.begin();
      this.store.lookFor(s.step.ref);
      this.target = `derived:${s.node.key}`;
      this.focusLater();
    }
  }
  protected again(): void {
    this.heading().nativeElement.focus();
    this.begin();
    this.store.again();
  }
  protected retry(): void {
    this.heading().nativeElement.focus();
    this.begin();
    this.store.retry();
  }
  /** From the drawing, or from another entry of the list: the part of an opened object, or else its first entry. */
  protected goTo(key: string): void {
    this.focus(`section:${key}`) || this.focus(`item:${key}`);
  }

  private add(step: Step, target: string): void {
    const steps = [...this.steps()!, step];
    const full =
      steps.length - 1 > MAX_OPENINGS ? `${MAX_OPENINGS} openings are the most that this page allows`
      : this.store.free(step) === 0 ? `the view already holds ${MAX_NODES} objects`
      : addressLength(steps) > MAX_ADDRESS ? 'the address of the page would become too long'
      : null;
    if (full !== null) {
      this.message.set(`Not opened: ${full}. Close something, or start from another object.`);
      return;
    }
    this.go(steps, target);
  }
  private go(steps: readonly Step[], target: string): void {
    this.target = target;
    void this.router.navigate(['/graph'], { queryParams: addressOf(steps) });
  }

  private begin(): void {
    this.before = new Set(this.view().nodes.map((n) => n.key));
    this.working = true;
    this.message.set('Reading…');
  }
  private report(now: ReadonlySet<string>): void {
    const added = [...now].filter((key) => !this.before.has(key)).length;
    const removed = [...this.before].filter((key) => !now.has(key)).length;
    const parts = [added > 0 ? `${added} added` : '', removed > 0 ? `${removed} removed` : ''].filter((p) => p !== '');
    const failed = this.store.halted() || this.store.refusal() !== null;
    this.message.set(failed ? 'A reading failed.' : parts.length === 0 ? 'No object added.' : `Objects: ${parts.join(', ')}.`);
  }

  /** Once the page has what the command asks for: there, or at the title if it is gone. */
  private focusLater(): void {
    const target = this.target;
    this.target = null;
    afterNextRender(
      () => {
        if (target !== null && this.focus(target)) {
          return;
        }
        // The command that was used, or went away with Back, must not take the focus with it.
        const active = document.activeElement;
        if (target !== null || active === null || active === document.body) {
          this.focus('list') || this.heading().nativeElement.focus();
        }
      },
      { injector: this.injector },
    );
  }
  private focus(target: string): boolean {
    const at = [...this.host.nativeElement.querySelectorAll<HTMLElement>('[data-focus], [data-node]')].find(
      (e) => e.dataset['focus'] === target || `item:${e.dataset['node']}` === target,
    );
    at?.focus();
    return at !== undefined;
  }
}
