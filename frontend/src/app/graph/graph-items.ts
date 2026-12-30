import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { Outcome } from '../identity/identity-ui';
import { codeText, principalQuery } from '../identity/view-model';
import { spanText } from '../posture/posture';
import { certaintyText, hasPrincipalPage, kindText } from './graph-text';
import { GraphNode, Item } from './graph-view';

/** What a node is, in words: its number, as in the drawing, its type and its identifier. */
@Component({
  selector: 'idv-graph-name',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<strong data-testid="number">{{ node().number }}</strong>&ngsp;<span data-testid="kind">{{ kind() }}</span>&ngsp;<span class="ref-id">{{ id() }}</span>`,
})
export class GraphName {
  readonly node = input.required<GraphNode>();
  protected kind(): string {
    const { ref } = this.node();
    return ref === null ? 'Organizational identity' : kindText(ref.type);
  }
  protected id(): string {
    const { ref, identityId } = this.node();
    return visible(ref?.nativeId ?? identityId ?? '');
  }
}

/** The page that the console has for an object: that of its principal or identity, or else that of its source. */
@Component({
  selector: 'idv-graph-page-link',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let n = node();
    @if (n.identityId; as id) {
      <a [routerLink]="['/identities/detail']" [queryParams]="{ id }">Identity page<span class="visually-hidden"> of {{ n.number }}</span></a>
    } @else if (n.ref) {
      @if (principal(n.ref.type)) {
        <a [routerLink]="['/principals/detail']" [queryParams]="query(n.ref)">Principal page<span class="visually-hidden"> of {{ n.number }}</span></a>
      } @else {
        <a [routerLink]="['/sources', n.ref.source]">Source page<span class="visually-hidden"> of {{ n.number }}</span></a>
      }
    }
  `,
})
export class GraphPageLink {
  readonly node = input.required<GraphNode>();
  protected readonly principal = hasPrincipalPage;
  protected readonly query = principalQuery;
}

/** The objects at the other end of some relations, each with what is known of the relation and of the object. */
@Component({
  selector: 'idv-graph-items',
  imports: [GraphName, GraphPageLink, Outcome],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <ul class="graph-items">
      @for (i of items(); track i.line.id) {
        <li tabindex="-1" data-testid="item" [attr.data-node]="i.node.key">
          <idv-graph-name [node]="i.node" />
          <div class="graph-facts">
            @if (i.line.kind === 'derived') {
              @if (i.line.outcome; as outcome) {
                <span class="tag" data-testid="derived">Derived, not observed</span>&ngsp;
                <idv-outcome [outcome]="outcome" [currency]="i.line.currency" />
              } @else {
                <span class="tag" data-testid="derived">Derived: the identity is computed from this record</span>
              }
            } @else if (i.relation) {
              @let r = i.relation;
              <span class="tag" data-testid="certainty">{{ certainty(r.applicability) }}</span>&ngsp;
              <span data-testid="age">{{ age(r.evidence.positiveFreshness) }}</span>&ngsp;
              @for (f of r.findings; track $index) {
                <span class="code" data-testid="relation-finding">{{ code(f.code) }}</span>&ngsp;
              }
            }
            @if (i.node.observed === false) {
              <span data-testid="never">Named by a relation, never observed itself</span>
            } @else if (i.node.applicability && i.node.applicability !== 'CONTEMPORARY') {
              <span data-testid="object-certainty">The object itself: {{ certainty(i.node.applicability) }}</span>
            }
          </div>
          <div class="graph-commands">
            @if (i.node.opened) {
              <button type="button" class="link" data-testid="go" (click)="go.emit(i.node)">Opened: go to its part<span class="visually-hidden"> {{ i.node.number }}</span></button>
            } @else {
              <button type="button" data-testid="open" (click)="open.emit(i.node)">Open<span class="visually-hidden"> {{ i.node.number }}</span></button>
            }
            <idv-graph-page-link [node]="i.node" />
          </div>
        </li>
      }
    </ul>
  `,
})
export class GraphItems {
  readonly items = input.required<Item[]>();
  readonly open = output<GraphNode>();
  readonly go = output<GraphNode>();
  protected readonly certainty = certaintyText;
  protected code(value: string): string {
    return visible(codeText(value));
  }
  protected age(freshness: { state: string; age: string | null } | null): string {
    const span = spanText(freshness?.age);
    const old = span === null ? 'Age not reported' : `Seen ${span} before this reading`;
    return freshness === null || freshness.state === 'FRESH' ? old : `${old} (${visible(codeText(freshness.state.toLowerCase().replaceAll('_', '-')))})`;
  }
}
