import { ChangeDetectionStrategy, Component } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { pageResource } from '../auth/api-access';
import { ApiError } from '../identity/identity-ui';
import { LATEST_EVALUATION_URL } from './governance-api';
import { EvaluationDocument } from './governance.models';
import { CHANGE_TEXT, OUTCOME_TEXT, RULE_TEXT, evaluationContradictsItself, textOf } from './governance-text';
import { EvaluationLine, GOVERNANCE_ERRORS, ObjectRefView, Reasons } from './governance-ui';

/** The latest evaluation: which controls ran, on what, and everything they could not judge. */
@Component({
  selector: 'idv-evaluation-page',
  imports: [ApiError, EvaluationLine, ObjectRefView, Reasons, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>Latest evaluation</h2>
    <p><a routerLink="/findings">All open findings</a></p>
    @if (page.error()) {
      <idv-api-error [error]="page.error()" [details]="errors" (retry)="page.retry()" />
    } @else if (document.hasValue()) {
      @let doc = document.value();
      <idv-evaluation-line [evaluation]="doc.evaluation" [doubtful]="doubtful(doc)" />
      @if (doc.evaluation; as e) {
        <section class="panel" aria-labelledby="controls-heading">
          <h3 id="controls-heading">Controls</h3>
          <p class="hint">A control that is not evaluable is not compliant, even with no violation: it could not see.</p>
          <div class="table-scroll" tabindex="0" role="region" aria-label="Controls, scrollable">
            <table data-testid="controls">
              <thead>
                <tr>
                  <th scope="col">Rule</th>
                  <th scope="col">Source</th>
                  <th scope="col">Could it see?</th>
                  <th scope="col">Objects by outcome</th>
                </tr>
              </thead>
              <tbody>
                @for (c of doc.controls; track $index) {
                  <tr>
                    <td>{{ c.rule }}: {{ text(texts.rule, c.rule) }}</td>
                    <td>{{ show(c.source) }}</td>
                    <td>
                      @if (c.enabled === false) {
                        <strong>Switched off</strong> in the declarations: no longer evaluated
                      } @else if (c.evaluable) {
                        Yes
                      } @else {
                        <strong>Not evaluable</strong>
                        @if (c.finding; as id) {
                          · <a [routerLink]="['/findings/detail']" [queryParams]="{ id }">why</a>
                        }
                      }
                    </td>
                    <td>
                      @for (o of entries(c.outcomes); track o[0]) {
                        <span class="tag">{{ text(texts.outcome, o[0]) }}: {{ o[1] }}</span>&ngsp;
                      } @empty {
                        No object
                      }
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        </section>

        <section class="panel" aria-labelledby="blind-heading">
          <h3 id="blind-heading">Objects that could not be evaluated</h3>
          @if (!doc.notEvaluableComplete || doc.notEvaluable.length < e.objectsNotEvaluable) {
            <p class="notice" data-testid="incomplete">
              {{ doc.notEvaluable.length }} of {{ e.objectsNotEvaluable }} are listed. The others are missing from this page, not from the evaluation.
            </p>
          }
          @if (doc.notEvaluable.length > 0) {
            <div class="table-scroll" tabindex="0" role="region" aria-label="Objects not evaluated, scrollable">
              <table data-testid="not-evaluable">
                <thead>
                  <tr>
                    <th scope="col">Rule</th>
                    <th scope="col">Object</th>
                    <th scope="col">Why</th>
                  </tr>
                </thead>
                <tbody>
                  @for (n of doc.notEvaluable; track $index) {
                    <tr>
                      <td>{{ n.rule }}</td>
                      <td>
                        <idv-object-ref [ref]="n.object" />
                        @if (n.related; as group) {
                          <div class="related">in <idv-object-ref [ref]="group" /></div>
                        }
                      </td>
                      <td><idv-reasons [reasons]="n.reasons" /></td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          } @else if (e.objectsNotEvaluable === 0) {
            <p data-testid="none-blind">None.</p>
          }
        </section>

        <section class="panel" aria-labelledby="basis-heading">
          <h3 id="basis-heading">What it was based on</h3>
          @if (e.runsInProgress.length > 0) {
            <p class="notice" data-testid="in-progress">
              A discovery was running at that moment, and its data were not used:
              @for (r of e.runsInProgress; track r.runId) {
                {{ show(r.source) }} ({{ show(r.status) }}){{ $last ? '.' : ', ' }}
              }
            </p>
          }
          <dl class="facts" data-testid="basis">
            <dt>Recorded at</dt>
            <dd>{{ e.recordedAt }}</dd>
            <dt>Rules</dt>
            <dd>{{ show(e.rulesVersion) }}</dd>
            <dt>Declarations</dt>
            <dd>{{ show(e.declarations.id) }}, version {{ e.declarations.version }} <span class="digest">{{ e.declarations.digest }}</span></dd>
            <dt>Findings by change, blind controls included</dt>
            <dd>
              @for (c of entries(e.changes); track c[0]) {
                <span class="tag">{{ text(texts.change, c[0]) }}: {{ c[1] }}</span>&ngsp;
              } @empty {
                None
              }
            </dd>
            @for (s of entries(e.epochs); track s[0]) {
              <dt>Epoch of {{ show(s[0]) }}</dt>
              <dd class="digest">{{ s[1] }}</dd>
            }
            <dt>Evaluation</dt>
            <dd class="digest">{{ e.id }}</dd>
            <dt>Ledger event</dt>
            <dd class="digest">{{ e.ledgerEventId }}</dd>
          </dl>
        </section>
      }
    } @else {
      <p data-testid="loading">Loading the latest evaluation…</p>
    }
  `,
})
export class EvaluationPage {
  protected readonly page = pageResource<EvaluationDocument>(() => LATEST_EVALUATION_URL);
  protected readonly document = this.page.resource;
  protected readonly errors = GOVERNANCE_ERRORS;
  protected readonly show = visible;
  protected readonly text = textOf;
  protected readonly doubtful = evaluationContradictsItself;
  protected readonly texts = { rule: RULE_TEXT, outcome: OUTCOME_TEXT, change: CHANGE_TEXT };

  protected entries<T>(map: Record<string, T>): [string, T][] {
    return Object.entries(map);
  }
}
