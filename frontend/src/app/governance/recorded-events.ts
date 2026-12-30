import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { isFindingId } from './governance-api';
import { ObjectRef } from './governance.models';
import { KIND_TEXT, SEVERITY_TEXT, changeText, credentialText, isApproval, problemText, relatedText, textOf, titleText } from './governance-text';
import { ExceptionView, ObjectRefView, Reasons } from './governance-ui';
import { RecordedEvent } from './history.models';

const sameObject = (a: ObjectRef, b: ObjectRef) => a.source === b.source && a.type === b.type && a.nativeId === b.nativeId;

/** What an evaluation said of each finding, as it was recorded then. */
@Component({
  selector: 'idv-recorded-events',
  imports: [ExceptionView, ObjectRefView, Reasons, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (events().length > 0) {
      <p data-testid="events-shown">{{ before() + 1 }} to {{ before() + events().length }} of {{ total() }}. A link opens the finding as it is today.</p>
      <div class="table-scroll" tabindex="0" role="region" aria-label="What it said of each finding, scrollable">
        <table class="many-columns" data-testid="recorded-events">
          <thead>
            <tr>
              <th scope="col">Finding</th>
              <th scope="col">Object</th>
              <th scope="col">What it said then</th>
            </tr>
          </thead>
          <tbody>
            @for (e of events(); track $index) {
              <tr>
                <td>
                  @if (linked(e.finding)) {
                    <a [routerLink]="['/findings/detail']" [queryParams]="{ id: e.finding }">{{ show(e.rule) }}: {{ show(titleOf(e.rule, e.detail?.kind)) }}</a>
                  } @else {
                    {{ show(e.rule) }} <span class="digest">{{ show(e.finding) }}</span>
                  }
                  <br /><span class="tag" [class.tag-severity-high]="e.severity === 'HIGH'">{{ show(text(texts.severity, e.severity)) }}</span>
                </td>
                <td>
                  @if (e.detail?.observed?.name; as name) {
                    <bdi class="ref-id">{{ e.detail?.observed?.namespace ? show(e.detail?.observed?.namespace ?? '') + '/' : '' }}{{ show(name) }}</bdi><br />
                  }
                  @if (e.detail?.name; as name) {
                    @if (name !== e.object.nativeId) {
                      <bdi class="ref-id">{{ show(name) }}</bdi><br />
                    }
                  }
                  <idv-object-ref [ref]="e.object" />
                  @if (e.rule === 'G04') {
                    @if (group(e); as g) {
                      <div class="related">{{ relatedText(e.object, g) }} <idv-object-ref [ref]="g" /></div>
                    } @else if (!approval(e.object.type)) {
                      <div class="related">What was recorded does not name the group.</div>
                    }
                  } @else if (e.rule === 'G09') {
                    @if (e.detail?.group; as g) {
                      <div class="related">for the entrusted group <idv-object-ref [ref]="g" /></div>
                    }
                  } @else if (e.rule === 'G07') {
                    @if (e.detail?.policy; as pair) {
                      <div class="related">for the pair of groups <bdi class="ref-id">{{ show(pair) }}</bdi></div>
                    } @else {
                      <div class="related">What was recorded does not name the pair of groups.</div>
                    }
                  }
                </td>
                <td>
                  <strong>{{ show(changeText(e, e.change)) }}</strong>
                  @if (e.detail; as d) {
                    <br />{{ show(text(texts.kind, d.kind)) }}@if (d.problem) {: {{ show(problemOf(d.kind, d.problem)) }}}@if (d.axis) {: {{ show(credentialText(d.axis, d.state ?? '')) }}}
                  }
                  @if (e.qualifications?.length) {
                    <div>Reservations:</div>
                    <idv-reasons [reasons]="e.qualifications ?? []" />
                  }
                  @if (e.reasons; as reasons) {
                    <idv-reasons [reasons]="reasons" />
                  }
                  @if (e.exception; as x) {
                    <br /><idv-exception [exception]="x" />
                  }
                </td>
              </tr>
            }
          </tbody>
        </table>
      </div>
    } @else {
      <p data-testid="no-events">No finding was open before this evaluation, and it opened none. What it could not judge is above.</p>
    }
  `,
})
export class RecordedEvents {
  readonly events = input.required<readonly RecordedEvent[]>();
  /** How many came on the pages before. */
  readonly before = input.required<number>();
  readonly total = input.required<number>();
  /**
   * The group of a member (G04). A finding that was closed has it only in its evidence, if it does: as the group, or as the
   * object that was no longer read, which can also be the member itself. An approval has the name of its group in its own.
   */
  protected readonly group = (e: RecordedEvent) =>
    e.detail?.group ?? e.evidence.find((x) => x.role === 'group' || (x.role === 'last-seen' && !sameObject(x.object, e.object)))?.object ?? null;
  protected readonly linked = isFindingId;
  protected readonly show = visible;
  protected readonly text = textOf;
  protected readonly changeText = changeText;
  protected readonly approval = isApproval;
  protected readonly relatedText = relatedText;
  protected readonly problemOf = problemText;
  protected readonly titleOf = titleText;
  protected readonly credentialText = credentialText;
  protected readonly texts = { severity: SEVERITY_TEXT, kind: KIND_TEXT };
}
