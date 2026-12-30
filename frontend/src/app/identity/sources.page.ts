import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { pageResource } from '../auth/api-access';
import { PROJECTION_SOURCES_URL, isSourceKey, sourceRequest } from './identity-api';
import { ProjectionFinding, ProjectionSourceDocument, ProjectionSourcesDocument, RunSummary } from './identity.models';
import { ApiError, Codes } from './identity-ui';
import { codeText } from './view-model';
import { queryKey } from './url-state';

function runText(run: RunSummary | null | undefined): string {
  if (!run) {
    return 'None';
  }
  const when = run.closedAt ?? run.receivedAt ?? 'time not reported';
  return `${run.outcome ?? run.status ?? 'state not reported'} at ${when}`;
}

function findingText(findings: readonly ProjectionFinding[]): string[] {
  return findings.map((f) => codeText(f.code));
}

/** Configured sources and their projection state (GET /projection/sources), as reported. */
@Component({
  selector: 'idv-sources-page',
  imports: [ApiError, Codes, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 #heading tabindex="-1">Sources</h2>
    <p class="hint">
      The state of each configured source in the projection. A source that is stale, degraded or incomplete
      limits what the evaluation can conclude about it.
    </p>
    @if (page.error(); as error) {
      <idv-api-error [error]="error" (retry)="heading.focus(); page.retry()" />
    } @else if (sources.hasValue()) {
      @let d = sources.value();
      <p class="evaluation-line">State at {{ d.context.evaluatedAt }} ·
        <button type="button" class="link" data-testid="read-again" (click)="heading.focus(); sources.reload()">Read again</button>
      </p>
      <div class="table-scroll" tabindex="0" role="region" aria-label="Sources, scrollable">
        <table data-testid="sources">
          <thead>
            <tr>
              <th scope="col">Source</th>
              <th scope="col">Connector</th>
              <th scope="col">Health</th>
              <th scope="col">Identity confidence</th>
              <th scope="col">Freshness</th>
              <th scope="col">Latest published run</th>
              <th scope="col">Latest complete run</th>
              <th scope="col">Limitations</th>
            </tr>
          </thead>
          <tbody>
            @for (s of d.sources; track s.source) {
              <tr>
                <th scope="row"><a [routerLink]="['/sources', s.source]">{{ s.source }}</a></th>
                <td>{{ s.connectorType ?? 'Not reported' }}</td>
                <td>{{ s.health }}</td>
                <td>{{ s.identityConfidence }}</td>
                <td>{{ s.freshness?.state ?? 'Not reported' }}</td>
                <td>{{ run(s.latestPublished) }}</td>
                <td>{{ run(s.latestComplete) }}</td>
                <td><idv-codes [codes]="s.limitations" empty="None" /></td>
              </tr>
            } @empty {
              <tr>
                <td colspan="8">No source is configured.</td>
              </tr>
            }
          </tbody>
        </table>
      </div>
    } @else {
      <p data-testid="loading">Loading the sources…</p>
    }
  `,
})
export class SourcesPage {
  protected readonly page = pageResource<ProjectionSourcesDocument>(() => PROJECTION_SOURCES_URL);
  protected readonly sources = this.page.resource;
  protected run(r: RunSummary | null): string {
    return runText(r);
  }
}

/** One source with its coverage entries (GET /projection/sources/{source}). */
@Component({
  selector: 'idv-source-detail-page',
  imports: [ApiError, Codes, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <p><a [routerLink]="['/sources']">← Sources</a></p>
    <h2 #heading tabindex="-1">Source {{ valid() ? source() : '' }}</h2>
    @if (!valid()) {
      <div class="alert" role="alert" data-testid="invalid-source">
        <strong>Invalid source name</strong>
        <p>No request was sent.</p>
      </div>
    } @else if (page.error(); as error) {
      <idv-api-error [error]="error" (retry)="heading.focus(); page.retry()" />
    } @else if (detail.hasValue()) {
      @let d = detail.value();
      @let s = d.source;
      <section class="panel" aria-labelledby="state-heading">
        <h3 id="state-heading">State at {{ d.context.evaluatedAt }}</h3>
        <dl class="facts" data-testid="source-state">
          <dt>Connector</dt>
          <dd>{{ s.connectorType ?? 'Not reported' }} {{ s.connectorInstance ?? '' }}</dd>
          <dt>Health</dt>
          <dd>{{ s.health }} <idv-codes [codes]="findings(s.healthFindings)" empty="" /></dd>
          <dt>Identity confidence</dt>
          <dd>{{ s.identityConfidence }} <idv-codes [codes]="findings(s.identityFindings)" empty="" /></dd>
          <dt>Freshness</dt>
          <dd>{{ s.freshness?.state ?? 'Not reported' }}</dd>
          <dt>Latest attempt</dt>
          <dd>{{ run(s.latestAttempt) }}</dd>
          <dt>Latest published</dt>
          <dd>{{ run(s.latestPublished) }}</dd>
          <dt>Latest complete</dt>
          <dd>{{ run(s.latestComplete) }}</dd>
          <dt>Open run</dt>
          <dd>{{ s.openRun ? s.openRun.activity : 'None' }}</dd>
          <dt>Unsuccessful since latest published</dt>
          <dd>{{ s.unsuccessfulSinceLatestPublishedCount }}{{ s.runHistoryTruncated ? ' (history truncated)' : '' }}</dd>
          <dt>Limitations</dt>
          <dd><idv-codes [codes]="s.limitations" empty="None" /></dd>
        </dl>
      </section>
      <section class="panel" aria-labelledby="coverage-heading">
        <h3 id="coverage-heading">Coverage</h3>
        <p class="hint">
          Whether the latest run covered each kind of object, and whether that coverage can support absence.
          An object type that was not covered is unknown, not absent.
        </p>
        <div class="table-scroll" tabindex="0" role="region" aria-label="Coverage, scrollable">
          <table data-testid="coverage">
            <thead>
              <tr>
                <th scope="col">Partition</th>
                <th scope="col">Kind</th>
                <th scope="col">Type</th>
                <th scope="col">In scope</th>
                <th scope="col">Latest result</th>
                <th scope="col">Latest coverage able to support absence</th>
                <th scope="col">Findings</th>
              </tr>
            </thead>
            <tbody>
              @for (c of d.coverage; track $index) {
                <tr>
                  <td>{{ c.partition }}</td>
                  <td>{{ c.kind }}</td>
                  <td>{{ c.type }}</td>
                  <td>{{ c.inConfiguredScope ? 'Yes' : 'No' }}</td>
                  <td>{{ c.latestResult }}</td>
                  <td data-testid="absence-eligible">{{ c.latestEligibleForAbsence ? 'Received at ' + (c.latestEligibleForAbsence.receivedAt ?? 'an unreported time') : 'None: absence cannot be concluded' }}</td>
                  <td><idv-codes [codes]="findings(c.findings)" empty="None" /></td>
                </tr>
              } @empty {
                <tr>
                  <td colspan="7">No coverage entry reported.</td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </section>
    } @else {
      <p data-testid="loading">Loading the source…</p>
    }
  `,
})
export class SourceDetailPage {
  readonly source = input<string | undefined, unknown>(undefined, { transform: queryKey });
  protected readonly valid = computed(() => isSourceKey(this.source()));
  protected readonly page = pageResource<ProjectionSourceDocument>(() => {
    const s = this.source();
    return isSourceKey(s) ? sourceRequest(s) : undefined;
  });
  protected readonly detail = this.page.resource;
  protected run(r: RunSummary | null): string {
    return runText(r);
  }
  protected findings(f: readonly ProjectionFinding[]): string[] {
    return findingText(f);
  }
}
