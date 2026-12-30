import { KeyValuePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { pageResource } from '../auth/api-access';
import { identityRequest, isIdentityId } from './identity-api';
import { IdentityDetailDocument } from './identity.models';
import { ApiError, Codes, EvidenceView, Outcome, PrincipalLink } from './identity-ui';
import { NATIVE_KIND_TEXT, label } from './view-model';
import { queryKey } from './url-state';

/** One organizational identity (GET /identity/identity?id=). */
@Component({
  selector: 'idv-identity-detail-page',
  imports: [ApiError, Codes, EvidenceView, KeyValuePipe, Outcome, PrincipalLink, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <p><a [routerLink]="['/identities']">← Organizational identities</a></p>
    <h2 #heading tabindex="-1">Organizational identity</h2>
    @if (!valid()) {
      <div class="alert" role="alert" data-testid="invalid-id">
        <strong>Invalid identity identifier</strong>
        <p>The address does not carry a well-formed identity identifier. No request was sent.</p>
      </div>
    } @else if (page.error(); as error) {
      <idv-api-error [error]="error" (retry)="heading.focus(); page.retry()" />
    } @else if (detail.hasValue()) {
      @let d = detail.value();
      <p class="evaluation-line">Evaluation of {{ d.context.evaluatedAt }}</p>
      <p class="related"><a [routerLink]="['/graph']" [queryParams]="{ identity: d.identity.identityId }" data-testid="relations">Relations</a> of this identity, one step at a time</p>
      <section class="panel" aria-labelledby="identity-heading">
        <h3 id="identity-heading" class="ref-id" data-testid="identity-id">{{ d.identity.identityId }}</h3>
        <dl class="facts">
          <dt>HR anchor</dt>
          <dd class="ref-id" data-testid="anchor">{{ d.identity.anchor.source }} / {{ d.identity.anchor.type }} / {{ d.identity.anchor.nativeId }}</dd>
          <dt>Findings</dt>
          <dd><idv-codes [codes]="d.identity.findings" /></dd>
        </dl>
        <h4>Anchor evidence</h4>
        <idv-evidence [evidence]="d.identity.anchorEvidence" />
        <h4>Employment facts reported by the HR source</h4>
        <dl class="facts" data-testid="employment">
          @for (e of d.identity.employment | keyvalue; track e.key) {
            <dt>{{ e.key }}</dt>
            <dd>{{ e.value ?? 'Not reported' }}</dd>
          } @empty {
            <dt>Facts</dt>
            <dd>None reported</dd>
          }
        </dl>
      </section>
      <section class="panel" aria-labelledby="associations-heading">
        <h3 id="associations-heading">Associated principals</h3>
        <p class="hint">
          Outcomes as the evaluation reports them. Only a confirmed, contemporary association is definitive;
          an association is never ownership.
        </p>
        @if (d.principals.length === 0) {
          <p data-testid="no-associations">No principal is associated with this identity in this evaluation.</p>
        } @else {
          <div class="table-scroll" tabindex="0" role="region" aria-label="Associated principals, scrollable">
            <table data-testid="associations">
              <thead>
                <tr>
                  <th scope="col">Principal</th>
                  <th scope="col">Native kind</th>
                  <th scope="col">Association</th>
                  <th scope="col">Definitive</th>
                  <th scope="col">Reasons</th>
                </tr>
              </thead>
              <tbody>
                @for (p of d.principals; track $index) {
                  <tr>
                    <td><idv-principal-link [ref]="p.ref" /></td>
                    <td>{{ kindLabel(p.classification.nativeKind) }}</td>
                    <td><idv-outcome [outcome]="p.association.outcome" [currency]="p.association.currency" /></td>
                    <td>{{ p.association.definitiveCurrent ? 'Yes' : 'No' }}</td>
                    <td><idv-codes [codes]="p.association.reasons" /></td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        }
      </section>
      @if (d.claimantGroups.length > 0) {
        <section class="panel" aria-labelledby="claimants-heading">
          <h3 id="claimants-heading">Shared identifier groups</h3>
          <p class="hint">Principals that present the same identifier value. The console does not choose between them.</p>
          @for (g of d.claimantGroups; track g.key) {
            <div class="group" data-testid="claimant-group">
              <p><strong>{{ g.source }}</strong>, value <span class="ref-id">{{ g.value }}</span></p>
              <ul>
                @for (c of g.claimants; track $index) {
                  <li><idv-principal-link [ref]="c" /></li>
                }
              </ul>
            </div>
          }
        </section>
      }
    } @else {
      <p data-testid="loading">Loading the identity…</p>
    }
  `,
})
export class IdentityDetailPage {
  readonly id = input<string | undefined, unknown>(undefined, { transform: queryKey });
  protected readonly valid = computed(() => isIdentityId(this.id()));
  protected readonly page = pageResource<IdentityDetailDocument>(() => {
    const id = this.id();
    return isIdentityId(id) ? identityRequest(id) : undefined;
  });
  protected readonly detail = this.page.resource;

  protected kindLabel(value: string): string {
    return label(NATIVE_KIND_TEXT as Record<string, string>, value);
  }
}
