import { ChangeDetectionStrategy, Component, ElementRef, afterRenderEffect, computed, input, output, viewChild } from '@angular/core';
import { BOX, PlacedNode, boxCentre, layout } from './graph-layout';
import { GraphView } from './graph-view';

/**
 * The drawing of the view. For whoever does not see it, it is one picture with a description: the list has the same
 * objects, numbers and words, and everything that can be done here. A click goes to the object in the list.
 */
@Component({
  selector: 'idv-graph-drawing',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div #frame class="graph-frame" tabindex="0" role="region" aria-label="Drawing, scrollable" data-testid="drawing-frame">
      @let d = drawing();
      <svg
        role="img"
        data-testid="drawing"
        [attr.aria-label]="description()"
        [attr.width]="d.width"
        [attr.height]="d.height"
        [attr.viewBox]="'0 0 ' + d.width + ' ' + d.height"
      >
        <defs>
          <marker id="graph-arrow" viewBox="0 0 8 8" refX="8" refY="4" markerWidth="8" markerHeight="8" orient="auto-start-reverse">
            <path d="M0 0 L8 4 L0 8 z" />
          </marker>
        </defs>
        @for (l of d.lines; track l.key) {
          <path
            class="graph-line"
            data-testid="drawn-line"
            [class.graph-derived]="l.derived"
            [class.graph-uncertain]="l.uncertain"
            [attr.d]="l.path"
            [attr.marker-end]="l.forward ? 'url(#graph-arrow)' : null"
            [attr.marker-start]="l.backward ? 'url(#graph-arrow)' : null"
          />
        }
        @for (p of d.nodes; track p.node.key) {
          <g class="graph-node" data-testid="drawn-node" [class.graph-opened]="p.node.opened" [class.graph-start]="$first" (click)="chosen.emit(p.node.key)">
            <rect [attr.x]="p.x - p.width / 2" [attr.y]="p.y - p.height / 2" [attr.width]="p.width" [attr.height]="box" rx="5" />
            <text class="graph-title" [attr.x]="p.x" [attr.y]="titleLine(p)">{{ p.title }}</text>
            @for (w of p.words; track $index) {
              <text class="graph-word" [attr.x]="p.x" [attr.y]="p.y - p.height / 2 + box + 11 + $index * 14">{{ w }}</text>
            }
          </g>
        }
      </svg>
    </div>
  `,
})
export class GraphDrawing {
  readonly view = input.required<GraphView>();
  readonly chosen = output<string>();
  protected readonly drawing = computed(() => layout(this.view()));
  protected readonly description = computed(() => {
    const { nodes, lines } = this.view();
    const amount = (n: number, one: string) => `${n} ${n === 1 ? one : `${one}s`}`;
    return `Drawing of ${amount(nodes.length, 'object')} and ${amount(lines.length, 'relation')}. The list has the same.`;
  });
  protected readonly box = BOX;
  private readonly frame = viewChild.required<ElementRef<HTMLElement>>('frame');

  constructor() {
    // Wider or higher than its frame: what was opened last starts in the middle, or it could be out of sight.
    afterRenderEffect(() => {
      const placed = this.drawing().nodes;
      const opened = this.view().sections.at(-1)?.node.key;
      const last = placed.find((p) => p.node.key === opened);
      const frame = this.frame().nativeElement;
      if (last !== undefined) {
        frame.scrollLeft = last.x - frame.clientWidth / 2;
        frame.scrollTop = last.y - frame.clientHeight / 2;
      }
    });
  }

  protected titleLine(p: PlacedNode): number {
    return boxCentre(p).y + 4;
  }
}
