import { ChangeDetectionStrategy, Component, ElementRef, computed, effect, input, untracked, viewChild } from '@angular/core';
import { RouterLink } from '@angular/router';
import { AskAbout } from '../access/ask-about';
import { accountName } from '../access/lists-text';
import { accountQuestion, identityQuestion } from '../access/lists-prepare';
import { pageResource } from '../auth/api-access';
import { AccountCredentials } from '../inventory/account-credentials';
import { isPrincipalRef, principalRequest } from './identity-api';
import { PrincipalDetailDocument, PrincipalRef } from './identity.models';
import { ApiError, Codes, EvidenceView, Outcome, PrincipalLink } from './identity-ui';
import { APPLICABILITY_TEXT, NATIVE_KIND_TEXT, OPERATOR_TEXT, label } from './view-model';
import { queryKey } from './url-state';

/** One principal or principal reference (GET /identity/principal?source&type&nativeId). */
@Component({
  selector: 'idv-principal-detail-page',
  imports: [AccountCredentials, ApiError, AskAbout, Codes, EvidenceView, Outcome, PrincipalLink, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <p><a [routerLink]="['/principals']">← Principals</a></p>
    <h2 #heading tabindex="-1" data-testid="entity-heading">{{ title() }}</h2>
    @if (!ref()) {
      <div class="alert" role="alert" data-testid="invalid-ref">
        <strong>Invalid principal address</strong>
        <p>The address does not carry a well-formed source, type and native identifier. No request was sent.</p>
      </div>
    } @else if (page.error(); as error) {
      <idv-api-error [error]="error" (retry)="heading.focus(); page.retry()" />
    } @else if (detail.hasValue()) {
      @let d = detail.value();
      @let p = d.principal;
      @let isReference = p.entityKind === 'PRINCIPAL_REFERENCE';
      @if (isReference) {
        <p class="notice" data-testid="reference-notice">
          This is a subject named by a Kubernetes binding, not an observed principal. Its existence and identity are not asserted.
        </p>
      }
      <p class="evaluation-line">Evaluation of {{ d.context.evaluatedAt }}</p>
      <p class="related"><a [routerLink]="['/graph']" [queryParams]="{ source: p.ref.source, type: p.ref.type, nativeId: p.ref.nativeId }" data-testid="relations">Relations</a> of this principal, one step at a time</p>
      <section class="panel" aria-labelledby="ref-heading">
        <h3 id="ref-heading" class="ref-id" data-testid="native-id">{{ p.ref.nativeId }}</h3>
        <dl class="facts">
          <dt>Source</dt>
          <dd>{{ p.ref.source }}</dd>
          <dt>Native type</dt>
          <dd>{{ p.ref.type }}</dd>
          <dt>Native kind</dt>
          <dd data-testid="native-kind">{{ kindLabel(p.classification.nativeKind) }}</dd>
          <dt>Technical class</dt>
          <dd>{{ p.classification.technicalClass }}</dd>
          <dt>Operator indication</dt>
          <dd data-testid="operator">{{ operatorLabel(p.classification.operator) }} (basis: {{ p.classification.basis }})</dd>
          <dt>Classification reasons</dt>
          <dd><idv-codes [codes]="p.classification.reasons" /></dd>
        </dl>
        <idv-evidence [evidence]="p.evidence" />
        @if (askable(); as q) {
          <h4>Access of this identity</h4>
          <idv-ask-about [question]="q" />
        }
      </section>

      @if (!isReference && p.ref.type !== 'ad.group') {
        <idv-account-credentials [ref]="p.ref" />
      }

      <section class="panel" aria-labelledby="association-heading">
        <h3 id="association-heading">Association with an organizational identity</h3>
        <p><idv-outcome [outcome]="p.association.outcome" [currency]="p.association.currency" /></p>
        <dl class="facts" data-testid="association">
          <dt>Definitive and current</dt>
          <dd data-testid="definitive">{{ p.association.definitiveCurrent ? 'Yes' : 'No' }}</dd>
          <dt>Identity</dt>
          <dd>
            @if (p.association.identityId; as id) {
              <a [routerLink]="['/identities/detail']" [queryParams]="{ id }" class="ref-id">{{ id }}</a>
            } @else {
              <span class="muted">None</span>
            }
          </dd>
          <dt>Rules applied</dt>
          <dd><idv-codes [codes]="p.association.basis" empty="None" /></dd>
          <dt>Identifier values presented</dt>
          <dd>
            @for (v of p.association.identifierValues; track $index; let last = $last) {
              <span class="ref-id" data-testid="presented-value">{{ v }}</span>@if (!last) {<span>, </span>}
            } @empty {
              <span class="muted">None</span>
            }
          </dd>
          <dt>Unresolved values</dt>
          <dd>
            @for (v of p.association.unresolvedValues; track $index; let last = $last) {
              <span class="ref-id" data-testid="unresolved-value">{{ v }}</span>@if (!last) {<span>, </span>}
            } @empty {
              <span class="muted">None</span>
            }
          </dd>
          <dt>Reasons</dt>
          <dd data-testid="association-reasons"><idv-codes [codes]="p.association.reasons" /></dd>
          <dt>Qualifications</dt>
          <dd><idv-codes [codes]="p.association.qualifications" empty="None" /></dd>
        </dl>
        @if (p.association.candidates.length > 0) {
          <h4>Candidate identities (not confirmed; the console does not choose)</h4>
          <div class="table-scroll" tabindex="0" role="region" aria-label="Candidate identities, scrollable">
            <table data-testid="candidates">
              <thead>
                <tr>
                  <th scope="col">Identity</th>
                  <th scope="col">HR anchor</th>
                  <th scope="col">Matching value</th>
                </tr>
              </thead>
              <tbody>
                @for (c of p.association.candidates; track $index) {
                  <tr>
                    <td><a [routerLink]="['/identities/detail']" [queryParams]="{ id: c.identityId }" class="ref-id">{{ c.identityId }}</a></td>
                    <td class="ref-id">{{ c.anchor.nativeId }}</td>
                    <td class="ref-id">{{ c.value }}</td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        }
        @if (p.association.anchorEvidence; as ae) {
          <h4 data-testid="anchor-evidence-heading">
            @switch (p.association.outcome) {
              @case ('CONFIRMED') { Evidence of the associated identity's HR anchor }
              @case ('CANDIDATE') { Evidence of the candidate identity's HR anchor (not confirmed) }
              @case ('AMBIGUOUS') { Evidence of the HR anchor of the only candidate (not an association) }
              @default { Evidence of an HR anchor (no association) }
            }
          </h4>
          <idv-evidence [evidence]="ae" />
        }
      </section>

      <section class="panel" aria-labelledby="ownership-heading">
        <h3 id="ownership-heading">Ownership</h3>
        <p data-testid="ownership">Undetermined. <idv-codes [codes]="p.ownership.reasons" /></p>
        <p class="hint">An association with a person is not ownership; no ownership evidence source exists in this release.</p>
      </section>

      @if (p.reference; as r) {
        <section class="panel" aria-labelledby="reference-heading">
          <h3 id="reference-heading">Binding subject</h3>
          <dl class="facts" data-testid="reference">
            <dt>Subject kind</dt>
            <dd>{{ r.kind }}</dd>
            <dt>Name</dt>
            <dd class="ref-id">{{ r.name }}</dd>
            <dt>Namespace</dt>
            <dd>{{ r.namespace ?? 'Not stated by the binding' }}</dd>
            <dt>API group</dt>
            <dd>{{ r.apiGroup ?? 'Not stated by the binding' }}</dd>
          </dl>
          <h4>Bindings naming this subject</h4>
          <ul data-testid="bindings">
            @for (b of r.bindings; track $index) {
              <li><span class="ref-id">{{ b.binding.type }} {{ b.binding.nativeId }}</span> · {{ applicability(b.applicability) }}</li>
            } @empty {
              <li>None in this evaluation</li>
            }
          </ul>
          @if (r.serviceAccounts.length > 0) {
            <h4>Service account named by the reference</h4>
            <div class="table-scroll" tabindex="0" role="region" aria-label="Service account links, scrollable">
              <table data-testid="service-account-links">
                <thead>
                  <tr>
                    <th scope="col">Service account</th>
                    <th scope="col">Link state</th>
                    <th scope="col">Evidence</th>
                    <th scope="col">Service account observed</th>
                  </tr>
                </thead>
                <tbody>
                  @for (l of r.serviceAccounts; track $index) {
                    <tr>
                      <td><idv-principal-link [ref]="l.serviceAccount" /></td>
                      <td>{{ l.state }}</td>
                      <td>{{ applicability(l.applicability) }}</td>
                      <td>
                        {{ l.endpointResolved ? 'Yes' : 'Not resolved' }}
                        @if (l.endpointApplicability; as ea) {
                          ({{ applicability(ea) }})
                        }
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          }
        </section>
      }

      @if (d.claimantGroups.length > 0) {
        <section class="panel" aria-labelledby="claimants-heading">
          <h3 id="claimants-heading">Shared identifier groups</h3>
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
      <p data-testid="loading">Loading the principal…</p>
    }
  `,
})
export class PrincipalDetailPage {
  readonly source = input<string | undefined, unknown>(undefined, { transform: queryKey });
  readonly type = input<string | undefined, unknown>(undefined, { transform: queryKey });
  readonly nativeId = input<string | undefined, unknown>(undefined, { transform: queryKey });

  protected readonly ref = computed<PrincipalRef | null>(() => {
    const candidate = { source: this.source(), type: this.type(), nativeId: this.nativeId() };
    return isPrincipalRef(candidate) ? candidate : null;
  });

  protected readonly page = pageResource<PrincipalDetailDocument>(() => {
    const ref = this.ref();
    return ref ? principalRequest(ref) : undefined;
  });
  protected readonly detail = this.page.resource;
  protected readonly title = computed(() =>
    this.detail.hasValue() && this.detail.value().principal.entityKind === 'PRINCIPAL_REFERENCE' ? 'Principal reference' : 'Principal',
  );
  /** Of an account the inventory has a UID only: its namespace and name are known where a binding names it. */
  protected readonly askable = computed(() => {
    if (!this.detail.hasValue()) {
      return null;
    }
    const { entityKind, ref, reference } = this.detail.value().principal;
    if (entityKind !== 'PRINCIPAL_REFERENCE') {
      return identityQuestion(ref);
    }
    return reference?.kind === 'ServiceAccount' && reference.namespace ? accountQuestion(ref.source, accountName(reference.namespace, reference.name)) : null;
  });
  private readonly heading = viewChild.required<ElementRef<HTMLElement>>('heading');

  constructor() {
    // From one principal to another the page stays, and the link that was followed goes away: the focus must not go with it.
    let shown = false;
    effect(() => {
      this.ref();
      if (shown) {
        untracked(() => this.heading().nativeElement.focus());
      }
      shown = true;
    });
  }

  protected kindLabel(value: string): string {
    return label(NATIVE_KIND_TEXT as Record<string, string>, value);
  }
  protected operatorLabel(value: string): string {
    return label(OPERATOR_TEXT as Record<string, string>, value);
  }
  protected applicability(value: string): string {
    return APPLICABILITY_TEXT[value] ?? value;
  }
}
