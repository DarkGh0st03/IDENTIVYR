import { ChangeDetectionStrategy, Component, ElementRef, computed, viewChild } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { pageResource } from '../auth/api-access';
import { ApiError } from '../identity/identity-ui';
import { ApiProblem } from '../identity/identity-api';
import { REMEDIATIONS_URL, isRemediationList } from './remediation-api';
import { standing } from './remediation-text';

/** What the general problems mean for the list. Without the feature the core has no such address. */
export const CORRECTIONS_ERRORS: Partial<Record<ApiProblem, string>> = {
  'not-found': 'This core does not offer corrections: they are not enabled. This says nothing about the findings.',
  unavailable: 'The history of the corrections, or the ledger that records this reading, is not available. Nothing was concluded.',
};

/** The latest corrections (GET /remediations), newest first. A correction starts from its finding. */
@Component({
  selector: 'idv-corrections-page',
  imports: [ApiError, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2 #heading tabindex="-1">Corrections</h2>
    <p class="hint">
      Proposals to delete a role binding that nobody authorised, and what became of them. A proposal starts from its
      <a routerLink="/findings" [queryParams]="{ rule: 'G03' }">finding</a>. Nobody approves here.
    </p>
    <p class="visually-hidden" role="status" data-testid="announcement">{{ announcement() }}</p>
    @if (page.error()) {
      <idv-api-error [error]="page.error()" [details]="errors" [titles]="titles" (retry)="again()" />
    } @else if (list(); as corrections) {
      <p><button type="button" data-testid="read-again" (click)="again()">Read again</button></p>
      @if (corrections.length === 0) {
        <p data-testid="empty">No correction was proposed. This says nothing about the findings.</p>
      } @else {
        <p data-testid="result-count">
          {{ corrections.length }} shown, newest first.
          @if (corrections.length >= 100) {
            Older ones are not listed.
          }
        </p>
        <div class="table-scroll" tabindex="0" role="region" aria-label="Corrections, scrollable">
          <table data-testid="corrections">
            <thead>
              <tr>
                <th scope="col">Role binding</th>
                <th scope="col">How it stands</th>
                <th scope="col">Proposed</th>
                <th scope="col">Finding</th>
              </tr>
            </thead>
            <tbody>
              @for (r of corrections; track r.operation) {
                <tr>
                  <td>
                    <a [routerLink]="['/corrections/detail']" [queryParams]="{ id: r.operation }"
                      ><bdi class="ref-id">{{ show(r.namespace) }}/{{ show(r.binding) }}</bdi></a
                    >
                    <br />{{ show(r.source) }}
                  </td>
                  <td>
                    @let s = stand(r);
                    <span aria-hidden="true">{{ s.symbol }}</span>&ngsp;<strong>{{ s.title }}</strong>
                  </td>
                  <td>{{ r.proposedAt }}</td>
                  <td><a [routerLink]="['/findings/detail']" [queryParams]="{ id: r.finding }">Finding</a></td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      }
    } @else if (page.resource.hasValue()) {
      <div class="alert" role="alert" data-testid="unknown-format">
        <strong>Unexpected response</strong>
        <p>The core answered in a form this console does not know. It is not known which corrections there are.</p>
      </div>
    } @else {
      <p data-testid="loading">Loading the corrections…</p>
    }
  `,
})
export class CorrectionsPage {
  protected readonly page = pageResource<unknown>(() => REMEDIATIONS_URL);
  protected readonly list = computed(() => {
    const value = this.page.resource.hasValue() ? this.page.resource.value() : null;
    return isRemediationList(value) ? value.remediations : null;
  });
  protected readonly announcement = computed(() => {
    const list = this.list();
    if (this.page.resource.isLoading()) {
      return 'Loading the corrections';
    }
    if (list !== null) {
      return `${list.length} ${list.length === 1 ? 'correction' : 'corrections'} shown`;
    }
    return '';
  });
  protected readonly errors = CORRECTIONS_ERRORS;
  protected readonly titles: Partial<Record<ApiProblem, string>> = { 'not-found': 'Corrections are not available (404)', unavailable: 'Corrections cannot be read now (503)' };
  private readonly heading = viewChild.required<ElementRef<HTMLElement>>('heading');
  protected readonly show = visible;
  protected readonly stand = standing;

  /** A retry goes away with the failure, and "Read again" with the answer if the new reading fails: the focus must not go with them. */
  protected again(): void {
    this.heading().nativeElement.focus();
    this.page.retry();
  }
}
