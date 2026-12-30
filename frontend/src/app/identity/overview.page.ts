import { KeyValuePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed } from '@angular/core';
import { pageResource } from '../auth/api-access';
import { IDENTITY_SUMMARY_URL } from './identity-api';
import { IdentitySummaryDocument } from './identity.models';
import { ApiError, Codes } from './identity-ui';
import { CURRENCY_TEXT, NATIVE_KIND_TEXT, OPERATOR_TEXT, OUTCOME_TEXT, codeText, label } from './view-model';

const OUTCOMES = Object.keys(OUTCOME_TEXT) as Array<keyof typeof OUTCOME_TEXT>;
const CURRENCIES = Object.keys(CURRENCY_TEXT) as Array<keyof typeof CURRENCY_TEXT>;

/**
 * Overview of one identity evaluation (GET /identity/summary): its context, the authoritative
 * source, the evaluated sources and the counts the API returns. No percentage, score or derived
 * metric. The summary is not subject to the listing limit, so it answers even when the full
 * listing would be refused.
 */
@Component({
  selector: 'idv-overview-page',
  imports: [ApiError, Codes, KeyValuePipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 #heading tabindex="-1">Identity inventory overview</h2>
    @if (page.error(); as error) {
      <idv-api-error [error]="error" (retry)="heading.focus(); page.retry()" />
    } @else if (summary.hasValue()) {
      @let s = summary.value();
      <section aria-labelledby="evaluation-heading" class="panel" data-testid="evaluation">
        <h3 id="evaluation-heading">Evaluation</h3>
        <dl class="facts">
          <dt>Evaluated at</dt>
          <dd data-testid="evaluated-at">{{ s.context.evaluatedAt }}</dd>
          <dt>Evaluator</dt>
          <dd>{{ s.context.evaluatorVersion }}</dd>
          <dt>Evaluation context</dt>
          <dd class="digest">{{ s.context.evaluationContextDigest }}</dd>
          <dt>Content digest</dt>
          <dd class="digest">{{ s.contentDigest }}</dd>
          <dt>Configuration</dt>
          <dd>
            {{ s.context.laboratory ? 'Laboratory configuration' : 'Configuration' }};
            enabled rules:
            @for (r of s.context.rules; track r.id) {
              <span class="code" data-testid="rule">{{ r.id }} ({{ r.trusted ? 'trusted' : 'candidate only' }})</span>
            } @empty {
              <span data-testid="no-rules">none: every principal is classification-only</span>
            }
          </dd>
        </dl>
        <button type="button" data-testid="reload" (click)="heading.focus(); summary.reload()">Evaluate again</button>
      </section>

      <section aria-labelledby="authority-heading" class="panel">
        <h3 id="authority-heading">Authoritative identity source</h3>
        @if (s.authoritativeSource.configured) {
          <dl class="facts" data-testid="authoritative-source">
            <dt>Source</dt>
            <dd>{{ s.authoritativeSource.source }}</dd>
            <dt>Health</dt>
            <dd>{{ s.authoritativeSource.health ?? 'Not reported' }}</dd>
            <dt>Identity confidence</dt>
            <dd>{{ s.authoritativeSource.identityConfidence ?? 'Not reported' }}</dd>
            <dt>Complete</dt>
            <dd>{{ s.authoritativeSource.incomplete ? 'No: the source is incomplete' : 'Yes' }}</dd>
          </dl>
        } @else {
          <p data-testid="no-authoritative-source">
            No authoritative identity source is configured. Organizational identities are not derived.
          </p>
        }
      </section>

      <section aria-labelledby="counts-heading" class="panel">
        <h3 id="counts-heading">Counts reported by the evaluation</h3>
        <p data-testid="counts-scope">
          These counts describe the sources that were evaluated, and nothing else.
          @if (notEvaluated().length > 0) {
            Not evaluated: {{ notEvaluated().join(', ') }}. A count, including 0, says nothing about
            {{ notEvaluated().length === 1 ? 'that source' : 'those sources' }}.
          }
          @if (s.authoritativeSource.incomplete) {
            The authoritative source is incomplete: identities may be missing.
          }
        </p>
        <dl class="facts" data-testid="counts">
          <dt>Organizational identities</dt>
          <dd data-testid="count-identities">{{ s.summary.identities }}</dd>
          <dt>Principals</dt>
          <dd data-testid="count-principals">{{ s.summary.principals }}</dd>
          <dt>Principal references</dt>
          <dd data-testid="count-references">{{ s.summary.references }}</dd>
          <dt>Definitive current associations</dt>
          <dd data-testid="count-definitive">{{ s.summary.definitiveCurrentAssociations }}</dd>
          <dt>Ownership</dt>
          <dd data-testid="ownership">Undetermined for {{ s.summary.ownershipUndetermined }} (ownership is not derived)</dd>
          <dt>Shared identifier groups</dt>
          <dd>{{ s.summary.claimantGroups }}</dd>
        </dl>

        <div class="table-scroll" tabindex="0" role="region" aria-label="Association outcome by evidence currency, scrollable">
          <table data-testid="outcome-by-currency">
            <caption>Association outcome by evidence currency (principals and references)</caption>
            <thead>
              <tr>
                <th scope="col">Outcome</th>
                @for (c of currencies; track c) {
                  <th scope="col">{{ currencyLabel(c) }}</th>
                }
              </tr>
            </thead>
            <tbody>
              @for (o of outcomesPresent(); track o) {
                <tr>
                  <th scope="row">{{ outcomeLabel(o) }}</th>
                  @for (c of currencies; track c) {
                    <td>{{ s.summary.outcomeByCurrency[o]?.[c] ?? 0 }}</td>
                  }
                </tr>
              }
            </tbody>
          </table>
        </div>

        <div class="columns">
          <table data-testid="native-kinds">
            <caption>Native kinds</caption>
            <tbody>
              @for (k of s.summary.nativeKinds | keyvalue; track k.key) {
                <tr>
                  <th scope="row">{{ kindLabel(k.key) }}</th>
                  <td>{{ k.value }}</td>
                </tr>
              }
            </tbody>
          </table>
          <table data-testid="operator-indications">
            <caption>Operator indications</caption>
            <tbody>
              @for (k of s.summary.operatorIndications | keyvalue; track k.key) {
                <tr>
                  <th scope="row">{{ operatorLabel(k.key) }}</th>
                  <td>{{ k.value }}</td>
                </tr>
              }
            </tbody>
          </table>
          <table data-testid="identity-findings">
            <caption>Identity findings</caption>
            <tbody>
              @for (k of s.summary.identityFindings | keyvalue; track k.key) {
                <tr>
                  <th scope="row">{{ code(k.key) }}</th>
                  <td>{{ k.value }}</td>
                </tr>
              } @empty {
                <tr>
                  <td>None reported</td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </section>

      <section aria-labelledby="sources-heading" class="panel">
        <h3 id="sources-heading">Sources in this evaluation</h3>
        <div class="table-scroll" tabindex="0" role="region" aria-label="Sources in this evaluation, scrollable">
          <table data-testid="evaluated-sources">
            <thead>
              <tr>
                <th scope="col">Source</th>
                <th scope="col">Connector</th>
                <th scope="col">Evaluated</th>
                <th scope="col">Principals</th>
                <th scope="col">References</th>
                <th scope="col">Anchors</th>
                <th scope="col">Outcomes</th>
              </tr>
            </thead>
            <tbody>
              @for (src of s.sources; track src.source) {
                <tr>
                  <th scope="row">{{ src.source }}</th>
                  <td>{{ src.connectorType ?? 'Not reported' }}</td>
                  <td>{{ src.evaluated ? 'Yes' : 'No: ' + code(src.reason ?? 'not reported') }}</td>
                  <td>{{ src.principals }}</td>
                  <td>{{ src.references }}</td>
                  <td>{{ src.anchors }}</td>
                  <td>
                    @for (o of s.summary.outcomeBySource[src.source] | keyvalue; track o.key) {
                      <span class="code">{{ outcomeLabel(o.key) }}: {{ o.value }}</span>
                    }
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </section>

      <section aria-labelledby="limitations-heading" class="panel">
        <h3 id="limitations-heading">Limitations of this evaluation</h3>
        <p><idv-codes [codes]="s.limitations" data-testid="limitations" /></p>
      </section>
    } @else {
      <p data-testid="loading">Evaluating the identity inventory…</p>
    }
  `,
})
export class OverviewPage {
  protected readonly page = pageResource<IdentitySummaryDocument>(() => IDENTITY_SUMMARY_URL);
  protected readonly summary = this.page.resource;
  protected readonly currencies = CURRENCIES;
  /** Sources the evaluation did not evaluate: the counts are silent about them, never zero for them. */
  protected readonly notEvaluated = computed(() =>
    this.summary.hasValue() ? this.summary.value().sources.filter((src) => !src.evaluated).map((src) => src.source) : [],
  );
  protected readonly outcomesPresent = computed(() => {
    const value = this.summary.hasValue() ? this.summary.value().summary.outcomeByCurrency : {};
    return [...OUTCOMES.filter((o) => o in value), ...Object.keys(value).filter((o) => !(OUTCOMES as string[]).includes(o))];
  });

  protected outcomeLabel(value: string): string {
    return label(OUTCOME_TEXT as Record<string, { label: string }>, value);
  }
  protected currencyLabel(value: string): string {
    return label(CURRENCY_TEXT as Record<string, { label: string }>, value);
  }
  protected kindLabel(value: string): string {
    return label(NATIVE_KIND_TEXT as Record<string, string>, value);
  }
  protected operatorLabel(value: string): string {
    return label(OPERATOR_TEXT as Record<string, string>, value);
  }
  protected code(value: string): string {
    return codeText(value);
  }
}
